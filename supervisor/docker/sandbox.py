"""Docker objects for a sandbox: its guest, and the namespace that fixes its network."""

import asyncio
from contextlib import suppress
from http import HTTPStatus
from ipaddress import IPv4Address, IPv4Network
import logging
from pathlib import Path

import aiodocker

from ..coresys import CoreSys
from ..exceptions import DockerError, DockerJobError
from ..jobs.const import JobConcurrency
from ..jobs.decorator import Job
from ..sandboxes import netns
from ..sandboxes.build import BUILD_SCRIPT
from ..sandboxes.const import (
    DEPS_DIR,
    GUEST_GROUP,
    GUEST_USER,
    GUESTS_DIR,
    NETWORK_DIR,
    SANDBOX_DATA,
    SOCK_DIR,
    TMP_DIR,
)
from ..sandboxes.egress import (
    BUILDER_UID,
    LOCAL_GRANTED,
    TABLE,
    Access,
    egress_rules,
    never_networks,
)
from .const import LABEL_MANAGED, Capabilities, DockerMount, MountType
from .interface import CommandReturn, DockerInterface
from .utils import split_image_tag

_LOGGER: logging.Logger = logging.getLogger(__name__)

SANDBOX_DOCKER_NAME = "sandbox_{sandbox_id}"
SANDBOX_NETWORK_NAME = "sandbox_{sandbox_id}_net"
SANDBOX_BUILDER_NAME = "sandbox_{sandbox_id}_build"
# Run as the namespace's program; plain standard library, so any Python runs it.
NETNS_SOURCE = Path(netns.__file__).read_text(encoding="utf-8")
BUILDER_PIDS_LIMIT = 512
BUILDER_MEMORY = 1024 * 1024 * 1024
PIDS_LIMIT = 256
MEMORY = 512 * 1024 * 1024
# The policy is loaded within milliseconds; the guest never starts before it is.
POLICY_CHECKS = 50
POLICY_CHECK_INTERVAL = 0.1


class DockerSandboxNetwork(DockerInterface):
    """A sandbox's network namespace, on a bridge network of its own, with its egress policy.

    It runs the Supervisor's own image, which carries nftables, so no other image is needed.
    It loads the policy, then sleeps holding the namespace the guest joins. Only it has
    NET_ADMIN; the guest has no capability and cannot reach it.
    """

    def __init__(self, coresys: CoreSys, sandbox_id: str) -> None:
        """Initialize the network namespace of one sandbox."""
        self.sandbox_id = sandbox_id
        super().__init__(coresys)

    @property
    def name(self) -> str:
        """Return name of the namespace's container, and of its Docker network."""
        return SANDBOX_NETWORK_NAME.format(sandbox_id=self.sandbox_id)

    @property
    def _supervisor_image(self) -> tuple[str | None, str]:
        """Return the reference the running Supervisor was started from, split.

        HA OS keeps the tag it starts the Supervisor from, while the version's own tag
        can be gone, so the namespace uses the same reference.
        """
        if not (ref := self.sys_supervisor.instance.meta_config.get("Image")):
            return self.sys_supervisor.image, str(self.sys_supervisor.version)
        image, tag = split_image_tag(ref)
        return image, tag or "latest"

    @property
    def image(self) -> str | None:
        """Return the Supervisor's own image."""
        return self._supervisor_image[0]

    @property
    def security_opt(self) -> list[str]:
        """Keep Docker's default seccomp profile."""
        return ["no-new-privileges"]

    async def _ensure_network(self) -> None:
        """Create the sandbox's bridge network, unless it exists."""
        try:
            await self.sys_docker.docker.networks.get(self.name)
        except aiodocker.DockerError as err:
            if err.status != HTTPStatus.NOT_FOUND:
                raise DockerError(
                    f"Can't get network {self.name}: {err}", _LOGGER.error
                ) from err
        else:
            return
        try:
            await self.sys_docker.docker.networks.create(
                {"Name": self.name, "Driver": "bridge", "Labels": {LABEL_MANAGED: ""}}
            )
        except aiodocker.DockerError as err:
            raise DockerError(
                f"Can't create network {self.name}: {err}", _LOGGER.error
            ) from err

    async def remove_network(self) -> None:
        """Remove the sandbox's bridge network."""
        try:
            network = await self.sys_docker.docker.networks.get(self.name)
            await network.delete()
        except aiodocker.DockerError as err:
            if err.status != HTTPStatus.NOT_FOUND:
                raise DockerError(
                    f"Can't remove network {self.name}: {err}", _LOGGER.error
                ) from err

    @Job(
        name="docker_sandbox_network_run",
        on_condition=DockerJobError,
        concurrency=JobConcurrency.GROUP_REJECT,
    )
    async def run(
        self,
        access: Access,
        host: list[IPv4Address] | None = None,
        local_networks: list[IPv4Network] | None = None,
    ) -> None:
        """Hold the namespace and load the policy; return once it is in place.

        `host` are the host's own addresses, which nothing reaches; `local_networks` the
        subnets of its interfaces, which local "all" opens. Then the namespace's program
        (netns.py) forwards the guest's DNS, applies the owner's grants, and reports.
        """
        await self._ensure_network()
        host = host or []
        await self._run(
            tag=self._supervisor_image[1],
            name=self.name,
            hostname=self.name.replace("_", "-"),
            detach=True,
            init=False,
            skip_cidfile=True,
            dns=False,
            network_mode=self.name,
            read_only=True,
            cap_drop=[Capabilities.ALL],
            cap_add=[Capabilities.NET_ADMIN],
            security_opt=self.security_opt,
            pids_limit=16,
            memory=64 * 1024 * 1024,
            mounts=[
                DockerMount(
                    type=MountType.BIND,
                    source=(
                        self.sys_config.path_extern_supervisor
                        / SANDBOX_DATA
                        / NETWORK_DIR
                        / self.sandbox_id
                    ).as_posix(),
                    target="/net",
                    read_only=False,
                )
            ],
            environment={
                "EGRESS_RULES": egress_rules(access, host, local_networks or []),
                "NETNS": NETNS_SOURCE,
                "INTERNET": access.internet,
                "HOSTS": ",".join(access.hosts),
                "GRANTS": "1" if access.local == LOCAL_GRANTED else "0",
                "NEVER": ",".join(never_networks(host)),
            },
            entrypoint=[
                "sh",
                "-c",
                'printf "%s" "$EGRESS_RULES" | nft -f - && exec python3 -c "$NETNS"',
            ],
        )
        for _ in range(POLICY_CHECKS):
            # The container may still be starting
            with suppress(DockerError):
                result = await self.sys_docker.container_run_inside(
                    self.name, f"nft list table {TABLE}"
                )
                if result.exit_code == 0:
                    return
            await asyncio.sleep(POLICY_CHECK_INTERVAL)
        await self.stop()
        raise DockerError(
            f"Egress policy of sandbox {self.sandbox_id} was not loaded", _LOGGER.error
        )


class DockerSandbox(DockerInterface):
    """A sandbox's guest: core's own image, booted as a satellite, from a fixed template.

    Nothing core asks for changes the template: core names a sandbox, and the Supervisor
    decides how it runs.
    """

    def __init__(self, coresys: CoreSys, sandbox_id: str) -> None:
        """Initialize the guest of one sandbox."""
        self.sandbox_id = sandbox_id
        # The Marketplace members' code the builder fetched: {domain: installation_id}
        self.code: dict[str, str] = {}
        super().__init__(coresys)

    @property
    def name(self) -> str:
        """Return name of the guest's container."""
        return SANDBOX_DOCKER_NAME.format(sandbox_id=self.sandbox_id)

    @property
    def image(self) -> str:
        """Return core's image: a sandbox always runs the code of the running release."""
        return self.sys_homeassistant.image

    @property
    def security_opt(self) -> list[str]:
        """Keep Docker's default seccomp profile, unlike the Supervisor's other containers."""
        return ["no-new-privileges"]

    @property
    def mounts(self) -> list[DockerMount]:
        """Return the guest's mounts.

        Its own config, its relay socket's folder, and what the builder made: the packages,
        and each Marketplace member's code. Only the config is writable.
        """
        root = self.sys_config.path_extern_supervisor / SANDBOX_DATA
        deps = root / DEPS_DIR / self.sandbox_id
        return [
            DockerMount(
                type=MountType.BIND,
                source=(root / GUESTS_DIR / self.sandbox_id / "config").as_posix(),
                target="/config",
                read_only=False,
            ),
            # Core creates the socket and lets anyone connect to it; the guest only connects.
            DockerMount(
                type=MountType.BIND,
                source=(root / SOCK_DIR / self.sandbox_id).as_posix(),
                target="/relay",
                read_only=True,
            ),
            DockerMount(
                type=MountType.BIND,
                source=(deps / "site-packages").as_posix(),
                target="/deps",
                read_only=True,
            ),
            *(
                DockerMount(
                    type=MountType.BIND,
                    source=(deps / "code" / installation_id / domain).as_posix(),
                    target=f"/config/custom_components/{domain}",
                    read_only=True,
                )
                for domain, installation_id in sorted(self.code.items())
            ),
        ]

    @Job(
        name="docker_sandbox_run",
        on_condition=DockerJobError,
        concurrency=JobConcurrency.GROUP_REJECT,
    )
    async def run(self, network_mode: str = "none") -> None:
        """Run the guest: with no network, or in its namespace once the policy is loaded."""
        # A guest in another container's namespace takes that container's hostname.
        hostname = (
            None
            if network_mode.startswith("container:")
            else self.name.replace("_", "-")
        )
        await self._run(
            tag=str(self.sys_homeassistant.version),
            name=self.name,
            hostname=hostname,
            detach=True,
            init=False,
            # No CID file: the guest gets no mount beyond its own.
            skip_cidfile=True,
            dns=False,
            network_mode=network_mode,
            user=f"{GUEST_USER}:{GUEST_GROUP}",
            read_only=True,
            cap_drop=[Capabilities.ALL],
            security_opt=self.security_opt,
            pids_limit=PIDS_LIMIT,
            memory=MEMORY,
            mounts=self.mounts,
            tmpfs={"/tmp": "rw,size=64m"},  # noqa: S108
            environment={
                "HOME": "/tmp",  # noqa: S108
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONPATH": "/deps",
            },
            entrypoint=["python3"],
            command=[
                "-m",
                "homeassistant",
                "--config",
                "/config",
                "--satellite",
                "--skip-pip",
            ],
        )
        _LOGGER.info(
            "Starting sandbox %s from %s with version %s",
            self.sandbox_id,
            self.image,
            self.sys_homeassistant.version,
        )


class DockerSandboxBuilder(DockerInterface):
    """A sandbox's disposable builder: core's image, confined like the guest.

    It runs in the sandbox's network namespace, under the same egress policy, and writes only
    its staging folder and its scratch space.
    """

    def __init__(self, coresys: CoreSys, sandbox_id: str) -> None:
        """Initialize the builder of one sandbox."""
        self.sandbox_id = sandbox_id
        super().__init__(coresys)

    @property
    def name(self) -> str:
        """Return name of the builder's container."""
        return SANDBOX_BUILDER_NAME.format(sandbox_id=self.sandbox_id)

    @property
    def image(self) -> str:
        """Return core's image, which has git, uv and the versions core pins."""
        return self.sys_homeassistant.image

    @property
    def security_opt(self) -> list[str]:
        """Keep Docker's default seccomp profile."""
        return ["no-new-privileges"]

    async def build(
        self, namespace: str, staging: str, plan: str, cutoff: str
    ) -> CommandReturn:
        """Run the build to its end and return its exit code and log."""
        root = self.sys_config.path_extern_supervisor / SANDBOX_DATA
        await self._run(
            tag=str(self.sys_homeassistant.version),
            name=self.name,
            detach=True,
            init=False,
            skip_cidfile=True,
            dns=False,
            network_mode=f"container:{namespace}",
            # Its own user: the policy gives it the internet, whatever the guest may reach.
            user=f"{BUILDER_UID}:{GUEST_GROUP}",
            read_only=True,
            cap_drop=[Capabilities.ALL],
            security_opt=self.security_opt,
            pids_limit=BUILDER_PIDS_LIMIT,
            memory=BUILDER_MEMORY,
            mounts=[
                DockerMount(
                    type=MountType.BIND,
                    source=(root / DEPS_DIR / staging).as_posix(),
                    target="/out",
                    read_only=False,
                ),
                DockerMount(
                    type=MountType.BIND,
                    source=(root / TMP_DIR / self.sandbox_id).as_posix(),
                    target="/tmp",  # noqa: S108
                    read_only=False,
                ),
            ],
            environment={
                "HOME": "/tmp",  # noqa: S108
                "UV_CACHE_DIR": "/tmp/uv",  # noqa: S108
                # Home Assistant's wheel index publishes no upload dates, so the release
                # hold would leave out everything it serves; the builder uses PyPI only.
                "UV_EXTRA_INDEX_URL": "",
                "CUTOFF": cutoff,
                "BUILD_PLAN": plan,
            },
            entrypoint=["python3", "-c", BUILD_SCRIPT],
        )
        container = self.sys_docker.containers.container(self.name)
        try:
            result = await container.wait()
            log = await container.log(stdout=True, stderr=True, follow=False)
        except aiodocker.DockerError as err:
            raise DockerError(
                f"Can't follow the build of sandbox {self.sandbox_id}: {err}",
                _LOGGER.error,
            ) from err
        finally:
            await self.stop()
        return CommandReturn(result["StatusCode"], log)
