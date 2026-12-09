"""Validate the sandbox record and core's requests."""

from ipaddress import IPv4Address
from typing import Any

import voluptuous as vol

from .const import (
    ATTR_ALLOW,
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
from .egress import (
    INTERNET_ALL,
    INTERNET_HOSTS,
    INTERNET_NONE,
    LOCAL_ALL,
    LOCAL_GRANTED,
    LOCAL_NONE,
    Access,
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
INTERNETS = [INTERNET_ALL, INTERNET_HOSTS, INTERNET_NONE]
LOCALS = [LOCAL_ALL, LOCAL_GRANTED, LOCAL_NONE]
# The names core used first, each a pair of internet and local access.
SHORTHANDS = {
    NETWORK_NONE: (INTERNET_NONE, LOCAL_NONE),
    NETWORK_INTERNET: (INTERNET_ALL, LOCAL_NONE),
    NETWORK_LAN: (INTERNET_ALL, LOCAL_GRANTED),
}
# A host name, or "*." and a domain for any name under it.
RE_HOST = r"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
_HOSTS = vol.All([vol.All(str, vol.Lower, vol.Match(RE_HOST))], vol.Length(max=64))


def _access_from_shorthand(sandbox: dict[str, Any]) -> dict[str, Any]:
    """Fill a sandbox's internet and local access from its network's shorthand."""
    internet, local = SHORTHANDS[sandbox.get(ATTR_NETWORK, NETWORK_NONE)]
    return {ATTR_INTERNET: internet, ATTR_LOCAL: local} | sandbox


def network_shorthand(internet: str, local: str) -> str:
    """Return the shorthand closest to an access, for what reads only that."""
    if internet == INTERNET_NONE and local == LOCAL_NONE:
        return NETWORK_NONE
    return NETWORK_INTERNET if local == LOCAL_NONE else NETWORK_LAN


def sandbox_access(sandbox: dict[str, Any]) -> Access:
    """Return what a recorded sandbox may reach."""
    return Access(
        internet=sandbox[ATTR_INTERNET],
        local=sandbox[ATTR_LOCAL],
        hosts=tuple(sandbox[ATTR_HOSTS]),
        allow=tuple(IPv4Address(ip) for ip in sandbox[ATTR_LAN_ALLOW]),
    )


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

SCHEMA_SANDBOX = vol.All(
    _access_from_shorthand,
    vol.Schema(
        {
            vol.Required(ATTR_ID): vol.Match(RE_SANDBOX_ID),
            vol.Optional(ATTR_NETWORK): vol.In(NETWORKS),
            vol.Required(ATTR_INTERNET): vol.In(INTERNETS),
            vol.Required(ATTR_LOCAL): vol.In(LOCALS),
            vol.Optional(ATTR_HOSTS, default=list): _HOSTS,
            vol.Optional(ATTR_LAN_ALLOW, default=list): [vol.All(str, _ipv4)],
            vol.Optional(ATTR_INSTALLATIONS, default=list): [
                vol.Match(RE_INSTALLATION_ID)
            ],
        },
        extra=vol.REMOVE_EXTRA,
    ),
)

# What core may set for a sandbox's access; a missing half keeps what it is.
SCHEMA_ACCESS = vol.Schema(
    {
        vol.Optional(ATTR_INTERNET): vol.In(INTERNETS),
        vol.Optional(ATTR_LOCAL): vol.In(LOCALS),
        vol.Optional(ATTR_HOSTS): _HOSTS,
    }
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
        # A shorthand for internet and local access; either given explicitly wins.
        vol.Optional(ATTR_NETWORK, default=NETWORK_NONE): vol.In(NETWORKS),
        vol.Optional(ATTR_INTERNET): vol.In(INTERNETS),
        vol.Optional(ATTR_LOCAL): vol.In(LOCALS),
        vol.Optional(ATTR_HOSTS, default=list): _HOSTS,
        vol.Optional(ATTR_GRANTS, default=list): [vol.In(GRANTS)],
        vol.Inclusive(ATTR_REPOSITORY, "git"): vol.Match(RE_REPOSITORY),
        vol.Inclusive(ATTR_REF, "git"): vol.Match(RE_REF),
        # Private addresses the integration may reach from the start; local "granted" only.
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
