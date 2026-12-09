"""What a sandbox may reach, and the policy that enforces it in its network namespace.

The policy is loaded in the sandbox's own namespace before its guest starts; the guest has no
NET_ADMIN to change it. Access has two independent halves:

- The internet: all of it, only named hosts, or none. With named hosts, the guest's DNS
  queries go to a forwarder in the namespace (netns.py), which answers only those names and
  lets through exactly the addresses it answered, until their answers expire.
- The local network: all of the host's own subnets, only the addresses granted (fixed at
  placement, or granted later by core after asking the owner), or none.

Never, whatever is allowed: core's and the Supervisor's addresses, which are the host's own
and every Docker network's (172.16.0.0/12, where the hassio network and each sandbox's bridge
live). The builder, which runs as its own user, reaches the internet to fetch code and
packages, never a private address.

Every attempt refused is recorded, private ones for core to ask the owner about, public ones
and the names looked up so core can recommend the least access an integration needs.
"""

from collections.abc import Iterable
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network

TABLE = "inet hsbx"

# Docker's networks, the hassio network among them; each one's gateway is the host.
NEVER_NETWORKS = (IPv4Network("172.16.0.0/12"),)

INTERNET_ALL = "all"
INTERNET_HOSTS = "hosts"
INTERNET_NONE = "none"
LOCAL_ALL = "all"
LOCAL_GRANTED = "granted"
LOCAL_NONE = "none"

GUEST_UID = 1000
BUILDER_UID = 1001
# Where the forwarder answers the guest's DNS queries, inside the namespace.
DNS_PORT = 5353


@dataclass(frozen=True, slots=True)
class Access:
    """What one sandbox may reach."""

    internet: str = INTERNET_NONE
    local: str = LOCAL_NONE
    # Names, or "*.example.com" for any name under it; with internet "hosts" only.
    hosts: tuple[str, ...] = ()
    # Addresses the guest may reach from the start; with local "granted" only.
    allow: tuple[IPv4Address, ...] = field(default=())

    @property
    def any(self) -> bool:
        """Return whether the sandbox has a network at all."""
        return self.internet != INTERNET_NONE or self.local != LOCAL_NONE


_RULES = """\
table inet hsbx {{
  set private4 {{
    type ipv4_addr
    flags interval
    elements = {{
      0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
      172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15,
      224.0.0.0/4, 240.0.0.0/4
    }}
  }}

  # Core and the Supervisor, on every address they have; nothing reaches them.
  set never {{
    type ipv4_addr
    flags interval
    elements = {{ {never} }}
  }}
{local_nets}
  # Addresses core granted after asking the owner, each until its expiry.
  set lan_allow {{
    type ipv4_addr
    flags timeout
  }}

  # Addresses the forwarder answered for an allowed name, until the answer expires.
  set hosts_allow {{
    type ipv4_addr
    flags timeout
  }}

  # What the guest tried and was refused: private for core to ask the owner, public to
  # recommend access.
  set denied {{
    type ipv4_addr . inet_proto . inet_service
    flags dynamic, timeout
    timeout 10m
    size 1024
  }}
  set refused_public {{
    type ipv4_addr . inet_proto . inet_service
    flags dynamic, timeout
    timeout 10m
    size 1024
  }}

  chain dns {{
    type nat hook output priority -110; policy accept;
    # The guest's lookups go to the forwarder, ahead of Docker's own redirection.
    meta skuid {guest_uid} ip daddr 127.0.0.11 udp dport 53 redirect to :{dns_port}
    meta skuid {guest_uid} ip daddr 127.0.0.11 tcp dport 53 redirect to :{dns_port}
  }}

  chain output {{
    type filter hook output priority 0; policy accept;
    oif "lo" accept
    ct state established,related accept
    meta nfproto ipv6 drop
    ip daddr @never reject with icmpx admin-prohibited
    # The builder: the internet, to fetch code and packages, and nothing private.
    meta skuid {builder_uid} ip daddr @private4 reject with icmpx admin-prohibited
    meta skuid {builder_uid} accept
{local_rules}    ip daddr @private4 meta l4proto {{ tcp, udp }} add @denied {{ ip daddr . meta l4proto . th dport }}
    # Refused at once rather than dropped, so a flow fails fast and core can ask.
    ip daddr @private4 reject with icmpx admin-prohibited
{internet_rules}  }}
}}
"""


def is_never(address: IPv4Address, host: Iterable[IPv4Address]) -> bool:
    """Return whether no grant may ever reach an address."""
    return address in set(host) or any(address in net for net in NEVER_NETWORKS)


def never_networks(host: Iterable[IPv4Address]) -> list[str]:
    """Return what nothing reaches: Docker's networks and the host's own addresses."""
    return [*(str(net) for net in NEVER_NETWORKS), *sorted({f"{ip}/32" for ip in host})]


def egress_rules(
    access: Access,
    host: Iterable[IPv4Address],
    local_networks: Iterable[IPv4Network] = (),
) -> str:
    """Return the policy enforcing a sandbox's access.

    `host` are the host's own addresses, which nothing reaches; `local_networks` the
    subnets of the host's interfaces, which local "all" opens.
    """
    host = list(host)
    local_nets = ""
    local_rules = ""
    if access.local == LOCAL_ALL:
        subnets = sorted(
            {
                str(net)
                for net in local_networks
                if not any(net.subnet_of(never) for never in NEVER_NETWORKS)
            }
        )
        if subnets:
            local_nets = (
                "\n  # The host's own subnets: the owner's network.\n"
                "  set local_nets {\n    type ipv4_addr\n    flags interval\n"
                f"    elements = {{ {', '.join(subnets)} }}\n  }}\n"
            )
            local_rules = "    ip daddr @local_nets accept\n"
    elif access.local == LOCAL_GRANTED:
        local_rules = "".join(
            f"    ip daddr {ip} accept\n" for ip in sorted(set(access.allow))
        )
        local_rules += "    ip daddr @lan_allow accept\n"
    internet_rules = ""
    if access.internet != INTERNET_ALL:
        if access.internet == INTERNET_HOSTS:
            internet_rules += "    ip daddr @hosts_allow accept\n"
        internet_rules += (
            "    meta l4proto { tcp, udp } add @refused_public"
            " { ip daddr . meta l4proto . th dport }\n"
            "    reject with icmpx admin-prohibited\n"
        )
    return _RULES.format(
        never=", ".join(never_networks(host)),
        local_nets=local_nets,
        local_rules=local_rules,
        internet_rules=internet_rules,
        guest_uid=GUEST_UID,
        builder_uid=BUILDER_UID,
        dns_port=DNS_PORT,
    )
