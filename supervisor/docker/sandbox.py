"""Docker object for a sandbox: a guest running sandboxed integrations."""

import logging

from ..coresys import CoreSys
from ..exceptions import DockerJobError
from ..jobs.const import JobConcurrency
from ..jobs.decorator import Job
from ..sandboxes.const import (
    GUEST_GROUP,
    GUEST_USER,
    GUESTS_DIR,
    SANDBOX_DATA,
    SOCK_DIR,
)
from .const import Capabilities, DockerMount, MountType
from .interface import DockerInterface

_LOGGER: logging.Logger = logging.getLogger(__name__)

SANDBOX_DOCKER_NAME = "sandbox_{sandbox_id}"
PIDS_LIMIT = 256
MEMORY = 512 * 1024 * 1024


class DockerSandbox(DockerInterface):
    """A sandbox's guest: core's own image, booted as a satellite, from a fixed template.

    Nothing core asks for changes the template: core names a sandbox, and the Supervisor
    decides how it runs.
    """

    def __init__(self, coresys: CoreSys, sandbox_id: str) -> None:
        """Initialize the guest of one sandbox."""
        self.sandbox_id = sandbox_id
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
        """Return the guest's mounts: its own config and its relay socket's folder."""
        root = self.sys_config.path_extern_supervisor / SANDBOX_DATA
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
        ]

    @Job(
        name="docker_sandbox_run",
        on_condition=DockerJobError,
        concurrency=JobConcurrency.GROUP_REJECT,
    )
    async def run(self) -> None:
        """Run the guest."""
        await self._run(
            tag=str(self.sys_homeassistant.version),
            name=self.name,
            hostname=self.name.replace("_", "-"),
            detach=True,
            init=False,
            # No CID file: the guest gets no mount beyond the two above.
            skip_cidfile=True,
            dns=False,
            network_mode="none",
            user=f"{GUEST_USER}:{GUEST_GROUP}",
            read_only=True,
            cap_drop=[Capabilities.ALL],
            security_opt=self.security_opt,
            pids_limit=PIDS_LIMIT,
            memory=MEMORY,
            mounts=self.mounts,
            tmpfs={"/tmp": "rw,size=64m"},  # noqa: S108
            environment={"HOME": "/tmp", "PYTHONDONTWRITEBYTECODE": "1"},  # noqa: S108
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
