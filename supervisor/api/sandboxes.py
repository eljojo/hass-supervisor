"""Sandboxes RESTful API: what core asks of the Supervisor for its sandboxed integrations."""

from typing import Any

from aiohttp import web

from ..coresys import CoreSysAttributes
from ..sandboxes.const import (
    ATTR_ALLOW,
    ATTR_DOMAIN,
    ATTR_GRANTS,
    ATTR_HOSTS,
    ATTR_ID,
    ATTR_INSTALLATIONS,
    ATTR_INTERNET,
    ATTR_LOCAL,
    ATTR_MEMORY,
    ATTR_NAME,
    ATTR_NETWORK,
    ATTR_REF,
    ATTR_REPOSITORY,
    ATTR_SANDBOX,
    ATTR_SANDBOXES,
    ATTR_STATE,
)
from ..sandboxes.validate import SCHEMA_ACCESS, SCHEMA_INSTALL
from .utils import api_process, api_validate, require_home_assistant


class APISandboxes(CoreSysAttributes):
    """Handle RESTful API for sandboxes. Only core may call it."""

    @api_process
    @require_home_assistant
    async def info(self, request: web.Request) -> dict[str, Any]:
        """Return the sandboxes, their guests' state and the installations."""
        return {
            ATTR_SANDBOXES: [
                {
                    **sandbox,
                    ATTR_STATE: await self.sys_sandboxes.guest(
                        sandbox[ATTR_ID]
                    ).current_state(),
                }
                for sandbox in self.sys_sandboxes.sandboxes
            ],
            ATTR_INSTALLATIONS: self.sys_sandboxes.installations,
            # Core decides from it whether integrations get sandboxes of their own.
            ATTR_MEMORY: await self.sys_sandboxes.memory(),
        }

    @api_process
    @require_home_assistant
    async def install(self, request: web.Request) -> dict[str, Any]:
        """Place an integration in a sandbox and build it."""
        body = await api_validate(SCHEMA_INSTALL, request)
        return await self.sys_sandboxes.install(
            body[ATTR_DOMAIN],
            body[ATTR_SANDBOX],
            body[ATTR_NETWORK],
            body[ATTR_GRANTS],
            body.get(ATTR_NAME),
            body.get(ATTR_REPOSITORY),
            body.get(ATTR_REF),
            body[ATTR_ALLOW],
            body.get(ATTR_INTERNET),
            body.get(ATTR_LOCAL),
            body[ATTR_HOSTS],
        )

    @api_process
    @require_home_assistant
    async def access(self, request: web.Request) -> None:
        """Change what a sandbox may reach."""
        body = await api_validate(SCHEMA_ACCESS, request)
        await self.sys_sandboxes.set_access(
            request.match_info["sandbox"],
            body.get(ATTR_INTERNET),
            body.get(ATTR_LOCAL),
            body.get(ATTR_HOSTS),
        )

    @api_process
    @require_home_assistant
    async def remove(self, request: web.Request) -> None:
        """Remove a sandboxed installation."""
        await self.sys_sandboxes.remove(request.match_info["installation"])

    @api_process
    @require_home_assistant
    async def start(self, request: web.Request) -> None:
        """Start a sandbox's guest."""
        await self.sys_sandboxes.start(request.match_info["sandbox"])

    @api_process
    @require_home_assistant
    async def stop(self, request: web.Request) -> None:
        """Stop a sandbox's guest."""
        await self.sys_sandboxes.stop(request.match_info["sandbox"])
