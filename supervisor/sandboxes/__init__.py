"""Sandboxes: guests the Supervisor launches for integrations core runs out of its process.

Core asks for them, naming an integration, a sandbox and its network. Everything else is
fixed here (`DockerSandbox`). The record of what runs where is this manager's data file,
which core reads at boot from its read-only mount of the sandbox folder.
"""

from contextlib import suppress
import logging
import os
from pathlib import Path
import secrets
import shutil
from typing import Any

from ..coresys import CoreSys, CoreSysAttributes
from ..docker.sandbox import DockerSandbox
from ..exceptions import DockerError, SandboxError, SandboxNotFound
from ..homeassistant.const import LANDINGPAGE
from ..utils.common import FileConfiguration
from .const import (
    ATTR_DOMAIN,
    ATTR_GRANTS,
    ATTR_ID,
    ATTR_INSTALLATION_ID,
    ATTR_INSTALLATIONS,
    ATTR_LAN_ALLOW,
    ATTR_NAME,
    ATTR_NETWORK,
    ATTR_SANDBOXES,
    ATTR_SOURCE,
    ATTR_VERSION,
    FILE_SANDBOX_RECORD,
    GUEST_GROUP,
    GUEST_USER,
    GUESTS_DIR,
    NETWORK_DIR,
    SANDBOX_DATA,
    SOCK_DIR,
    SOURCE_CORE,
)
from .validate import SCHEMA_SANDBOX_RECORD

_LOGGER: logging.Logger = logging.getLogger(__name__)

GUEST_CONFIGURATION = "homeassistant:\n  name: Satellite\n"


class Sandboxes(CoreSysAttributes, FileConfiguration):
    """Manage sandboxes and the integrations placed in them."""

    def __init__(self, coresys: CoreSys) -> None:
        """Initialize the sandbox manager."""
        super().__init__(FILE_SANDBOX_RECORD, SCHEMA_SANDBOX_RECORD)
        self.coresys: CoreSys = coresys
        self._guests: dict[str, DockerSandbox] = {}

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

    def guest(self, sandbox_id: str) -> DockerSandbox:
        """Return the guest container of a sandbox."""
        if sandbox_id not in self._guests:
            self._guests[sandbox_id] = DockerSandbox(self.coresys, sandbox_id)
        return self._guests[sandbox_id]

    @property
    def _core_installed(self) -> bool:
        version = self.sys_homeassistant.version
        return version is not None and version != LANDINGPAGE

    def _prepare(self, sandbox_ids: list[str]) -> None:
        """Create the shared folders and each sandbox's own.

        Must be run in executor.
        """
        for folder in (SOCK_DIR, NETWORK_DIR, GUESTS_DIR):
            (self.path / folder).mkdir(parents=True, exist_ok=True)
        for sandbox_id in sandbox_ids:
            (self.path / SOCK_DIR / sandbox_id).mkdir(exist_ok=True)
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
        for folder in (GUESTS_DIR, SOCK_DIR, NETWORK_DIR):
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

    async def start(self, sandbox_id: str) -> None:
        """Start a sandbox's guest, unless it is running."""
        self.get(sandbox_id)
        if not self._core_installed:
            raise SandboxError(
                "Home Assistant Core is not installed; a sandbox runs its image",
                _LOGGER.error,
            )
        await self.sys_run_in_executor(self._prepare, [sandbox_id])
        await self.guest(sandbox_id).run()

    async def stop(self, sandbox_id: str) -> None:
        """Stop a sandbox's guest."""
        self.get(sandbox_id)
        await self.guest(sandbox_id).stop()

    async def install(
        self,
        domain: str,
        sandbox_id: str,
        network: str,
        grants: list[str],
        name: str | None = None,
    ) -> dict[str, Any]:
        """Place a core integration in a sandbox, creating the sandbox if needed.

        Core reads the record at boot, so it runs the integration after its next restart.
        """
        if any(item[ATTR_DOMAIN] == domain for item in self.installations):
            raise SandboxError(f"{domain} is already sandboxed", _LOGGER.error)
        sandbox = next((s for s in self.sandboxes if s[ATTR_ID] == sandbox_id), None)
        if sandbox is not None and sandbox[ATTR_NETWORK] != network:
            raise SandboxError(
                f"Sandbox {sandbox_id} has network {sandbox[ATTR_NETWORK]}; every"
                " integration in it shares it",
                _LOGGER.error,
            )
        installation = {
            ATTR_INSTALLATION_ID: secrets.token_hex(6),
            ATTR_DOMAIN: domain,
            ATTR_NAME: name or domain,
            # A core integration is the version of the core it runs in.
            ATTR_VERSION: str(self.sys_homeassistant.version),
            ATTR_GRANTS: sorted(grants),
            ATTR_SOURCE: SOURCE_CORE,
        }
        if sandbox is None:
            sandbox = {
                ATTR_ID: sandbox_id,
                ATTR_NETWORK: network,
                ATTR_LAN_ALLOW: [],
                ATTR_INSTALLATIONS: [],
            }
            self.sandboxes.append(sandbox)
        sandbox[ATTR_INSTALLATIONS].append(installation[ATTR_INSTALLATION_ID])
        self.installations.append(installation)
        await self.save_data()
        _LOGGER.info("Placed %s in sandbox %s", domain, sandbox_id)
        return installation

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
                await self.guest(sandbox[ATTR_ID]).stop()
                self._guests.pop(sandbox[ATTR_ID], None)
                await self.sys_run_in_executor(self._discard, sandbox[ATTR_ID])
        await self.save_data()
        _LOGGER.info("Removed %s from its sandbox", installation[ATTR_DOMAIN])
