"""Sandboxes: guests the Supervisor launches for integrations core runs out of its process.

Core asks for them, naming an integration, its source, a sandbox and its network. Everything
else is fixed here (`docker/sandbox.py`). The record of what runs where is this manager's
data file, which core reads at boot from its read-only mount of the sandbox folder.
"""

from contextlib import suppress
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
import json
import logging
import os
from pathlib import Path
import secrets
import shutil
from typing import Any

import voluptuous as vol

from ..coresys import CoreSys, CoreSysAttributes
from ..docker.sandbox import DockerSandbox, DockerSandboxBuilder, DockerSandboxNetwork
from ..exceptions import DockerError, SandboxError, SandboxNotFound
from ..homeassistant.const import LANDINGPAGE
from ..utils.common import FileConfiguration
from .build import RELEASE_HOLD_DAYS
from .const import (
    ATTR_DOMAIN,
    ATTR_GRANTS,
    ATTR_HOSTS,
    ATTR_ID,
    ATTR_INSTALLATION_ID,
    ATTR_INSTALLATIONS,
    ATTR_INTERNET,
    ATTR_LAN_ALLOW,
    ATTR_LOCAL,
    ATTR_NAME,
    ATTR_NETWORK,
    ATTR_REF,
    ATTR_REPOSITORY,
    ATTR_SANDBOXES,
    ATTR_SOURCE,
    ATTR_VERSION,
    DEPS_DIR,
    FILE_SANDBOX_RECORD,
    GUEST_GROUP,
    GUEST_USER,
    GUESTS_DIR,
    NETWORK_DIR,
    NETWORK_NONE,
    SANDBOX_DATA,
    SOCK_DIR,
    SOURCE_CORE,
    SOURCE_GIT,
    TMP_DIR,
)
from .egress import BUILDER_UID, INTERNET_HOSTS, LOCAL_GRANTED, is_never
from .validate import (
    SCHEMA_BUILT,
    SCHEMA_SANDBOX_RECORD,
    SHORTHANDS,
    network_shorthand,
    sandbox_access,
)

_LOGGER: logging.Logger = logging.getLogger(__name__)

GUEST_CONFIGURATION = "homeassistant:\n  name: Satellite\n"
# The end of a failed build's log that reaches core.
BUILD_LOG_TAIL = 20
# A new sandbox's guest uses about 130 MiB (measured on x86_64); with a margin.
SANDBOX_MEMORY = 192 * 1024 * 1024
# What a new sandbox must leave the host, whatever core decided: below it, none is created.
MEMORY_FLOOR = 256 * 1024 * 1024


def read_memory() -> dict[str, int]:
    """Return the host's total and available memory in bytes.

    /proc/meminfo is not namespaced, so the Supervisor's container reads the host's.
    Must be run in executor.
    """
    values: dict[str, int] = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, _, rest = line.partition(":")
        if key in ("MemTotal", "MemAvailable"):
            values[key] = int(rest.split()[0]) * 1024
    return {"total": values["MemTotal"], "available": values["MemAvailable"]}


class Sandboxes(CoreSysAttributes, FileConfiguration):
    """Manage sandboxes and the integrations placed in them."""

    def __init__(self, coresys: CoreSys) -> None:
        """Initialize the sandbox manager."""
        super().__init__(FILE_SANDBOX_RECORD, SCHEMA_SANDBOX_RECORD)
        self.coresys: CoreSys = coresys
        self._guests: dict[str, DockerSandbox] = {}
        self._networks: dict[str, DockerSandboxNetwork] = {}
        self._builders: dict[str, DockerSandboxBuilder] = {}

    @property
    def path(self) -> Path:
        """Return the sandbox folder, shared with core."""
        return self.sys_config.path_supervisor / SANDBOX_DATA

    @property
    def sandboxes(self) -> list[dict[str, Any]]:
        """Return the sandboxes."""
        return self._data[ATTR_SANDBOXES]

    @property
    def installations(self) -> list[dict[str, Any]]:
        """Return the sandboxed installations."""
        return self._data[ATTR_INSTALLATIONS]

    def get(self, sandbox_id: str) -> dict[str, Any]:
        """Return a sandbox."""
        for sandbox in self.sandboxes:
            if sandbox[ATTR_ID] == sandbox_id:
                return sandbox
        raise SandboxNotFound(f"No sandbox {sandbox_id}")

    def members(self, sandbox: dict[str, Any]) -> list[dict[str, Any]]:
        """Return the installations placed in a sandbox."""
        return [
            item
            for item in self.installations
            if item[ATTR_INSTALLATION_ID] in sandbox[ATTR_INSTALLATIONS]
        ]

    async def memory(self) -> dict[str, int]:
        """Return the host's total and available memory in bytes."""
        return await self.sys_run_in_executor(read_memory)

    def guest(self, sandbox_id: str) -> DockerSandbox:
        """Return the guest container of a sandbox."""
        if sandbox_id not in self._guests:
            self._guests[sandbox_id] = DockerSandbox(self.coresys, sandbox_id)
        return self._guests[sandbox_id]

    def network(self, sandbox_id: str) -> DockerSandboxNetwork:
        """Return the network namespace of a sandbox."""
        if sandbox_id not in self._networks:
            self._networks[sandbox_id] = DockerSandboxNetwork(self.coresys, sandbox_id)
        return self._networks[sandbox_id]

    def builder(self, sandbox_id: str) -> DockerSandboxBuilder:
        """Return the builder of a sandbox."""
        if sandbox_id not in self._builders:
            self._builders[sandbox_id] = DockerSandboxBuilder(self.coresys, sandbox_id)
        return self._builders[sandbox_id]

    @property
    def _host_interfaces(self) -> list[IPv4Interface]:
        return [
            address
            for interface in self.sys_host.network.interfaces
            if interface.ipv4
            for address in interface.ipv4.address
            if isinstance(address, IPv4Interface)
        ]

    @property
    def _host_addresses(self) -> list[IPv4Address]:
        """Return the host's own IPv4 addresses, where core listens too."""
        return [address.ip for address in self._host_interfaces]

    @property
    def _local_networks(self) -> list[IPv4Network]:
        """Return the subnets of the host's interfaces: the owner's local network."""
        return [address.network for address in self._host_interfaces]

    @property
    def _core_installed(self) -> bool:
        version = self.sys_homeassistant.version
        return version is not None and version != LANDINGPAGE

    def _prepare(self, sandbox_ids: list[str]) -> None:
        """Create the shared folders and each sandbox's own.

        Must be run in executor.
        """
        for folder in (SOCK_DIR, NETWORK_DIR, GUESTS_DIR, DEPS_DIR, TMP_DIR):
            (self.path / folder).mkdir(parents=True, exist_ok=True)
        for sandbox_id in sandbox_ids:
            (self.path / SOCK_DIR / sandbox_id).mkdir(exist_ok=True)
            # Core writes the owner's grants here; only the namespace container mounts it.
            (self.path / NETWORK_DIR / sandbox_id).mkdir(exist_ok=True)
            # A sandbox that was never built has nothing to import beyond core's image.
            (self.path / DEPS_DIR / sandbox_id / "site-packages").mkdir(
                parents=True, exist_ok=True
            )
            config = self.path / GUESTS_DIR / sandbox_id / "config"
            config.mkdir(parents=True, exist_ok=True)
            # Without one, Home Assistant writes its default, which sets up default_config.
            if not (yaml := config / "configuration.yaml").exists():
                yaml.write_text(GUEST_CONFIGURATION)
            # The guest runs unprivileged and owns nothing else.
            for path in (config.parent, config, yaml):
                os.chown(path, GUEST_USER, GUEST_GROUP)

    def _discard(self, sandbox_id: str) -> None:
        """Remove a sandbox's own folders.

        Must be run in executor.
        """
        for folder in (GUESTS_DIR, SOCK_DIR, NETWORK_DIR, DEPS_DIR, TMP_DIR):
            shutil.rmtree(self.path / folder / sandbox_id, ignore_errors=True)

    async def load(self) -> None:
        """Write the record for core and start every sandbox's guest."""
        await self.sys_run_in_executor(
            self._prepare, [sandbox[ATTR_ID] for sandbox in self.sandboxes]
        )
        # Core reads the record at boot, so it exists before core's first start.
        await self.save_data()
        if not self._core_installed:
            return
        for sandbox in self.sandboxes:
            with suppress(SandboxError, DockerError):
                await self.start(sandbox[ATTR_ID])

    def _require_core(self) -> None:
        if not self._core_installed:
            raise SandboxError(
                "Home Assistant Core is not installed; a sandbox runs its image",
                _LOGGER.error,
            )

    async def start(self, sandbox_id: str) -> None:
        """Start a sandbox's guest, unless it is running; its network policy first."""
        sandbox = self.get(sandbox_id)
        self._require_core()
        await self.sys_run_in_executor(self._prepare, [sandbox_id])
        network_mode = NETWORK_NONE
        if (access := sandbox_access(sandbox)).any:
            network = self.network(sandbox_id)
            await network.run(access, self._host_addresses, self._local_networks)
            network_mode = f"container:{network.name}"
        guest = self.guest(sandbox_id)
        guest.code = {
            item[ATTR_DOMAIN]: item[ATTR_INSTALLATION_ID]
            for item in self.members(sandbox)
            if item[ATTR_SOURCE] == SOURCE_GIT
        }
        await guest.run(network_mode)

    async def stop(self, sandbox_id: str) -> None:
        """Stop a sandbox's guest, then its network namespace."""
        self.get(sandbox_id)
        await self._stop(sandbox_id)

    async def _stop(self, sandbox_id: str) -> None:
        await self.guest(sandbox_id).stop()
        await self.network(sandbox_id).stop()

    async def _restart_if_running(self, sandbox_id: str) -> None:
        """Restart a running guest, so it picks up a new build."""
        if await self.guest(sandbox_id).is_running():
            await self.guest(sandbox_id).stop()
            await self.start(sandbox_id)

    def _staging(self, sandbox_id: str) -> None:
        """Give the builder an empty staging folder and scratch space.

        Must be run in executor.
        """
        for path in (
            self.path / DEPS_DIR / f"{sandbox_id}.new",
            self.path / TMP_DIR / sandbox_id,
        ):
            shutil.rmtree(path, ignore_errors=True)
            path.mkdir(parents=True)
            # The builder runs as its own user; the guest reads what it made by group.
            os.chown(path, BUILDER_UID, GUEST_GROUP)

    def _finish_build(self, sandbox_id: str, succeeded: bool) -> Any:
        """Swap a successful build in for the previous one; return its manifests.

        Must be run in executor.
        """
        staging = self.path / DEPS_DIR / f"{sandbox_id}.new"
        shutil.rmtree(self.path / TMP_DIR / sandbox_id, ignore_errors=True)
        if not succeeded:
            shutil.rmtree(staging, ignore_errors=True)
            return None
        manifests = json.loads((staging / "manifests.json").read_text())
        current = self.path / DEPS_DIR / sandbox_id
        shutil.rmtree(current, ignore_errors=True)
        staging.rename(current)
        return manifests

    async def _build(self, sandbox: dict[str, Any]) -> dict[str, dict[str, str]]:
        """Build a sandbox's members together; return each one's name and version.

        The previous build stays in place unless this one succeeds.
        """
        sandbox_id = sandbox[ATTR_ID]
        plan = [
            {
                ATTR_INSTALLATION_ID: item[ATTR_INSTALLATION_ID],
                ATTR_DOMAIN: item[ATTR_DOMAIN],
                **(
                    {ATTR_REPOSITORY: item[ATTR_REPOSITORY], ATTR_REF: item[ATTR_REF]}
                    if item[ATTR_SOURCE] == SOURCE_GIT
                    else {}
                ),
            }
            for item in self.members(sandbox)
        ]
        cutoff = (datetime.now(UTC) - timedelta(days=RELEASE_HOLD_DAYS)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        await self.sys_run_in_executor(self._prepare, [sandbox_id])
        await self.sys_run_in_executor(self._staging, sandbox_id)
        # Fetching needs the internet, so a builder always runs under the egress policy,
        # whatever network the guest has.
        network = self.network(sandbox_id)
        guest_running = await self.guest(sandbox_id).is_running()
        await network.run(
            sandbox_access(sandbox), self._host_addresses, self._local_networks
        )
        try:
            result = await self.builder(sandbox_id).build(
                network.name, f"{sandbox_id}.new", json.dumps(plan), cutoff
            )
        finally:
            if not sandbox_access(sandbox).any or not guest_running:
                await network.stop()
        manifests = await self.sys_run_in_executor(
            self._finish_build, sandbox_id, result.exit_code == 0
        )
        if manifests is None:
            tail = "".join(result.log[-BUILD_LOG_TAIL:])
            raise SandboxError(
                f"Building sandbox {sandbox_id} failed:\n{tail}", _LOGGER.error
            )
        try:
            return SCHEMA_BUILT(manifests)
        except vol.Invalid as err:
            raise SandboxError(
                f"Building sandbox {sandbox_id} gave an invalid result: {err}",
                _LOGGER.error,
            ) from err

    async def install(
        self,
        domain: str,
        sandbox_id: str,
        network: str,
        grants: list[str],
        name: str | None = None,
        repository: str | None = None,
        ref: str | None = None,
        allow: list[str] | None = None,
        internet: str | None = None,
        local: str | None = None,
        hosts: list[str] | None = None,
    ) -> dict[str, Any]:
        """Place an integration in a sandbox, creating the sandbox if needed, and build it.

        A core integration comes with core's image; a Marketplace one is fetched from its
        repository at the commit core names. Core reads the record at boot, so it runs the
        integration after its next restart.
        """
        self._require_core()
        if any(item[ATTR_DOMAIN] == domain for item in self.installations):
            raise SandboxError(f"{domain} is already sandboxed", _LOGGER.error)
        if not any(s[ATTR_ID] == sandbox_id for s in self.sandboxes):
            memory = await self.memory()
            if memory["available"] - SANDBOX_MEMORY < MEMORY_FLOOR:
                raise SandboxError(
                    f"Not enough memory for another sandbox:"
                    f" {memory['available'] // 2**20} MiB available",
                    _LOGGER.error,
                )
        allow = allow or []
        hosts = sorted(set(hosts or []))
        shorthand_internet, shorthand_local = SHORTHANDS[network]
        internet = internet or shorthand_internet
        local = local or shorthand_local
        if allow and local != LOCAL_GRANTED:
            raise SandboxError(
                "Only a sandbox with granted local access reaches given addresses",
                _LOGGER.error,
            )
        if hosts and internet != INTERNET_HOSTS:
            raise SandboxError(
                "Only a sandbox limited to named hosts takes a list of them",
                _LOGGER.error,
            )
        host = self._host_addresses
        if never := [ip for ip in allow if is_never(IPv4Address(ip), host)]:
            raise SandboxError(
                f"A sandbox never reaches {', '.join(never)}: they belong to Home"
                " Assistant or the Supervisor",
                _LOGGER.error,
            )
        sandbox = next((s for s in self.sandboxes if s[ATTR_ID] == sandbox_id), None)
        if sandbox is not None and (
            (sandbox[ATTR_INTERNET], sandbox[ATTR_LOCAL]) != (internet, local)
            or (hosts and hosts != sandbox[ATTR_HOSTS])
            or (allow and sorted(allow) != sorted(sandbox[ATTR_LAN_ALLOW]))
        ):
            raise SandboxError(
                f"Sandbox {sandbox_id} has other access; every integration in it"
                " shares it",
                _LOGGER.error,
            )
        installation: dict[str, Any] = {
            ATTR_INSTALLATION_ID: secrets.token_hex(6),
            ATTR_DOMAIN: domain,
            ATTR_NAME: name or domain,
            # A core integration is the version of the core it runs in.
            ATTR_VERSION: str(self.sys_homeassistant.version),
            ATTR_GRANTS: sorted(grants),
            ATTR_SOURCE: SOURCE_CORE,
        }
        if repository is not None:
            installation |= {
                ATTR_SOURCE: SOURCE_GIT,
                ATTR_REPOSITORY: repository,
                ATTR_REF: ref,
            }
        created = sandbox is None
        if sandbox is None:
            sandbox = {
                ATTR_ID: sandbox_id,
                ATTR_NETWORK: network_shorthand(internet, local),
                ATTR_INTERNET: internet,
                ATTR_LOCAL: local,
                ATTR_HOSTS: hosts,
                ATTR_LAN_ALLOW: sorted(set(allow)),
                ATTR_INSTALLATIONS: [],
            }
            self.sandboxes.append(sandbox)
        sandbox[ATTR_INSTALLATIONS].append(installation[ATTR_INSTALLATION_ID])
        self.installations.append(installation)
        try:
            built = await self._build(sandbox)
        except SandboxError, DockerError:
            # Nothing is recorded for an integration that did not build.
            self.installations.remove(installation)
            sandbox[ATTR_INSTALLATIONS].remove(installation[ATTR_INSTALLATION_ID])
            if created:
                self.sandboxes.remove(sandbox)
            raise
        if installation[ATTR_SOURCE] == SOURCE_GIT:
            manifest = built[installation[ATTR_INSTALLATION_ID]]
            installation[ATTR_NAME] = name or manifest[ATTR_NAME] or domain
            installation[ATTR_VERSION] = manifest[ATTR_VERSION]
        await self.save_data()
        _LOGGER.info("Placed %s in sandbox %s", domain, sandbox_id)
        await self._restart_if_running(sandbox_id)
        return installation

    async def set_access(
        self,
        sandbox_id: str,
        internet: str | None = None,
        local: str | None = None,
        hosts: list[str] | None = None,
    ) -> None:
        """Change what a sandbox may reach; a running one restarts under the new policy."""
        sandbox = self.get(sandbox_id)
        internet = internet or sandbox[ATTR_INTERNET]
        local = local or sandbox[ATTR_LOCAL]
        hosts = sorted(set(hosts)) if hosts is not None else sandbox[ATTR_HOSTS]
        if internet != INTERNET_HOSTS:
            hosts = []
        sandbox |= {
            ATTR_INTERNET: internet,
            ATTR_LOCAL: local,
            ATTR_HOSTS: hosts,
            ATTR_NETWORK: network_shorthand(internet, local),
        }
        await self.save_data()
        _LOGGER.info(
            "Sandbox %s now reaches internet %s%s, local %s",
            sandbox_id,
            internet,
            f" ({', '.join(hosts)})" if hosts else "",
            local,
        )
        if await self.guest(sandbox_id).is_running():
            await self._stop(sandbox_id)
            await self.start(sandbox_id)

    async def remove(self, installation_id: str) -> None:
        """Remove an installation; a sandbox left empty is stopped and removed."""
        installation = next(
            (
                item
                for item in self.installations
                if item[ATTR_INSTALLATION_ID] == installation_id
            ),
            None,
        )
        if installation is None:
            raise SandboxNotFound(f"No installation {installation_id}")
        self.installations.remove(installation)
        for sandbox in list(self.sandboxes):
            if installation_id not in sandbox[ATTR_INSTALLATIONS]:
                continue
            sandbox[ATTR_INSTALLATIONS].remove(installation_id)
            if not sandbox[ATTR_INSTALLATIONS]:
                self.sandboxes.remove(sandbox)
                await self._stop(sandbox[ATTR_ID])
                await self.network(sandbox[ATTR_ID]).remove_network()
                self._guests.pop(sandbox[ATTR_ID], None)
                self._networks.pop(sandbox[ATTR_ID], None)
                self._builders.pop(sandbox[ATTR_ID], None)
                await self.sys_run_in_executor(self._discard, sandbox[ATTR_ID])
        await self.save_data()
        _LOGGER.info("Removed %s from its sandbox", installation[ATTR_DOMAIN])
