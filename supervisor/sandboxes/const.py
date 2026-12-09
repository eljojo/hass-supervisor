"""Constants for sandboxed integrations."""

from pathlib import Path, PurePath

from ..const import SUPERVISOR_DATA

SANDBOX_DATA = PurePath("sandbox")
# The record core reads at boot (homeassistant/sandbox.py on core's sandbox branch). The
# Supervisor keeps it as its own data file, so there is one copy, which core mounts read-only.
FILE_SANDBOX_RECORD = Path(SUPERVISOR_DATA, SANDBOX_DATA, "installations.json")

# Inside core's container.
PATH_CORE_SANDBOX = PurePath("/sandbox")
ENV_CORE_SANDBOX_ROOT = "HASS_SANDBOX_ROOT"

# Below the sandbox data folder. Core serves each sandbox's relay socket in sock/<id> and
# writes the owner's network grants in network/<id>; each guest keeps its own config in
# guests/<id>/config.
SOCK_DIR = "sock"
NETWORK_DIR = "network"
GUESTS_DIR = "guests"
# deps/<id>: what the builder made for a sandbox, its members' code and packages; read-only
# in the guest. tmp/<id>: the builder's scratch space, on disk since wheels can be large.
DEPS_DIR = "deps"
TMP_DIR = "tmp"

GUEST_USER = 1000
GUEST_GROUP = 100

ATTR_SANDBOXES = "sandboxes"
ATTR_INSTALLATIONS = "installations"
ATTR_INSTALLATION_ID = "installation_id"
ATTR_DOMAIN = "domain"
ATTR_NAME = "name"
ATTR_VERSION = "version"
ATTR_GRANTS = "grants"
ATTR_SOURCE = "source"
ATTR_ID = "id"
ATTR_NETWORK = "network"
ATTR_LAN_ALLOW = "lan_allow"
ATTR_SANDBOX = "sandbox"
ATTR_STATE = "state"
ATTR_REPOSITORY = "repository"
ATTR_REF = "ref"
ATTR_ALLOW = "allow"
ATTR_MEMORY = "memory"
ATTR_INTERNET = "internet"
ATTR_LOCAL = "local"
ATTR_HOSTS = "hosts"

# A core integration, whose code comes with core's image.
SOURCE_CORE = "core"
# A Marketplace integration: a repository at a recorded commit.
SOURCE_GIT = "git"
# No network at all.
NETWORK_NONE = "none"
# The internet, never a private address (egress.py).
NETWORK_INTERNET = "internet"
# The internet, and the private addresses the owner allowed: at placement, or when core asks.
NETWORK_LAN = "lan"
GRANT_LOCATION = "location"
