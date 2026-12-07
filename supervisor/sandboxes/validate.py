"""Validate the sandbox record and core's requests."""

from ipaddress import IPv4Address

import voluptuous as vol

from .const import (
    ATTR_ALLOW,
    ATTR_DOMAIN,
    ATTR_GRANTS,
    ATTR_ID,
    ATTR_INSTALLATION_ID,
    ATTR_INSTALLATIONS,
    ATTR_LAN_ALLOW,
    ATTR_NAME,
    ATTR_NETWORK,
    ATTR_REF,
    ATTR_REPOSITORY,
    ATTR_SANDBOX,
    ATTR_SANDBOXES,
    ATTR_SOURCE,
    ATTR_VERSION,
    GRANT_LOCATION,
    NETWORK_INTERNET,
    NETWORK_LAN,
    NETWORK_NONE,
    SOURCE_CORE,
    SOURCE_GIT,
)

# The same patterns core applies when it reads the record. A sandbox ID names a container
# and folders, so it never holds a dot or a slash.
RE_DOMAIN = r"^[a-z0-9_]{1,64}$"
RE_INSTALLATION_ID = r"^[a-f0-9]{12,32}$"
RE_SANDBOX_ID = r"^[a-z0-9_-]{1,32}$"
# A Marketplace integration comes from a public repository over HTTPS, at a full commit
# hash, so the code the owner reviewed is the code that runs.
RE_REPOSITORY = r"^https://[A-Za-z0-9.-]+(/[A-Za-z0-9._-]+)+$"
RE_REF = r"^[0-9a-f]{40}$"

GRANTS = [GRANT_LOCATION]


def _ipv4(value: str) -> str:
    """Return a single IPv4 address in its normal form."""
    try:
        return str(IPv4Address(value))
    except ValueError as err:
        raise vol.Invalid(f"{value} is not an IPv4 address") from err


NETWORKS = [NETWORK_NONE, NETWORK_INTERNET, NETWORK_LAN]
SOURCES = [SOURCE_CORE, SOURCE_GIT]

SCHEMA_INSTALLATION = vol.Schema(
    {
        vol.Required(ATTR_INSTALLATION_ID): vol.Match(RE_INSTALLATION_ID),
        vol.Required(ATTR_DOMAIN): vol.Match(RE_DOMAIN),
        vol.Required(ATTR_NAME): vol.All(str, vol.Length(min=1, max=100)),
        vol.Required(ATTR_VERSION): vol.All(str, vol.Length(max=50)),
        vol.Optional(ATTR_GRANTS, default=list): [vol.In(GRANTS)],
        vol.Required(ATTR_SOURCE): vol.In(SOURCES),
        vol.Inclusive(ATTR_REPOSITORY, "git"): vol.Match(RE_REPOSITORY),
        vol.Inclusive(ATTR_REF, "git"): vol.Match(RE_REF),
    },
    extra=vol.REMOVE_EXTRA,
)

SCHEMA_SANDBOX = vol.Schema(
    {
        vol.Required(ATTR_ID): vol.Match(RE_SANDBOX_ID),
        vol.Required(ATTR_NETWORK): vol.In(NETWORKS),
        vol.Optional(ATTR_LAN_ALLOW, default=list): [vol.All(str, _ipv4)],
        vol.Optional(ATTR_INSTALLATIONS, default=list): [vol.Match(RE_INSTALLATION_ID)],
    },
    extra=vol.REMOVE_EXTRA,
)

SCHEMA_SANDBOX_RECORD = vol.Schema(
    {
        vol.Optional(ATTR_SANDBOXES, default=list): [SCHEMA_SANDBOX],
        vol.Optional(ATTR_INSTALLATIONS, default=list): [SCHEMA_INSTALLATION],
    },
    extra=vol.REMOVE_EXTRA,
)

SCHEMA_INSTALL = vol.Schema(
    {
        vol.Required(ATTR_DOMAIN): vol.Match(RE_DOMAIN),
        vol.Optional(ATTR_NAME): vol.All(str, vol.Length(min=1, max=100)),
        vol.Required(ATTR_SANDBOX): vol.Match(RE_SANDBOX_ID),
        vol.Optional(ATTR_NETWORK, default=NETWORK_NONE): vol.In(NETWORKS),
        vol.Optional(ATTR_GRANTS, default=list): [vol.In(GRANTS)],
        vol.Inclusive(ATTR_REPOSITORY, "git"): vol.Match(RE_REPOSITORY),
        vol.Inclusive(ATTR_REF, "git"): vol.Match(RE_REF),
        # Private addresses the integration may reach from the start; network "lan" only.
        vol.Optional(ATTR_ALLOW, default=list): vol.All(
            [vol.All(str, _ipv4)], vol.Length(max=32)
        ),
    }
)

# What the builder reports of each member's manifest.
SCHEMA_BUILT = vol.Schema(
    {
        vol.Match(RE_INSTALLATION_ID): {
            vol.Required(ATTR_NAME): vol.All(str, vol.Length(max=100)),
            vol.Required(ATTR_VERSION): vol.All(str, vol.Length(max=50)),
        }
    }
)
