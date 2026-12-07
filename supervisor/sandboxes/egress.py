"""Egress policy of a sandbox with network, and the agent that applies the owner's grants.

The policy is loaded in the sandbox's own network namespace before its guest starts; the
guest has no NET_ADMIN to change it. Docker's embedded DNS answers on loopback and forwards
from outside the namespace, so no resolver needs an exception.

Every private and special-purpose IPv4 range is refused, and each refused attempt recorded.
With network "lan", the addresses the owner allowed are let through: those fixed when the
integration was placed, and those core grants later (agent below). Never, whatever is
allowed: core's and the Supervisor's addresses, which are the host's own and every Docker
network's (172.16.0.0/12, where the hassio network and each sandbox's bridge live).
"""

from collections.abc import Iterable
from ipaddress import IPv4Address, IPv4Network

TABLE = "inet hsbx"

# Docker's networks, the hassio network among them; each one's gateway is the host.
NEVER_NETWORKS = (IPv4Network("172.16.0.0/12"),)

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

  # Core and the Supervisor, on every address they have; no grant reaches them.
  set never {{
    type ipv4_addr
    flags interval
    elements = {{ {never} }}
  }}

  # Addresses core granted after asking the owner, each until its expiry (the agent).
  set lan_allow {{
    type ipv4_addr
    flags timeout
  }}

  # What the guest tried and was refused, for core to ask the owner about.
  set denied {{
    type ipv4_addr . inet_proto . inet_service
    flags dynamic, timeout
    timeout 10m
    size 1024
  }}

  chain output {{
    type filter hook output priority 0; policy accept;
    oif "lo" accept
    ct state established,related accept
    meta nfproto ipv6 drop
    ip daddr @never reject with icmpx admin-prohibited
{allow}    ip daddr @lan_allow accept
    ip daddr @private4 meta l4proto {{ tcp, udp }} add @denied {{ ip daddr . meta l4proto . th dport }}
    # Refused at once rather than dropped, so a flow fails fast and core can ask.
    ip daddr @private4 reject with icmpx admin-prohibited
  }}
}}
"""


def is_never(address: IPv4Address, host: Iterable[IPv4Address]) -> bool:
    """Return whether no grant may ever reach an address."""
    return address in set(host) or any(address in net for net in NEVER_NETWORKS)


def egress_rules(host: Iterable[IPv4Address], allow: Iterable[IPv4Address]) -> str:
    """Return the policy for a sandbox: the host's addresses never, `allow` always."""
    never = [*(str(net) for net in NEVER_NETWORKS), *sorted({str(ip) for ip in host})]
    return _RULES.format(
        never=", ".join(never),
        allow="".join(f"    ip daddr {ip} accept\n" for ip in sorted(set(allow))),
    )


# Runs in the namespace container of a sandbox with network "lan", with NET_ADMIN only, as
# the Supervisor's image's Python. /net is the sandbox's folder in network/, which core
# writes and the guest never sees. Every half second: publish what the kernel refused
# (denied.json), and when core's grants.json changes, allow exactly those addresses, each
# until its expiry, then confirm by copying it to applied.json. The kernel expires them.
GRANT_AGENT = """\
import ipaddress, json, os, subprocess, time

NET = "/net"
NEVER = [ipaddress.ip_network(n) for n in os.environ["NEVER"].split(",")]


def nft(*args, stdin=None):
    return subprocess.run(["nft", *args], input=stdin, capture_output=True, text=True)


def publish(name, content):
    with open(f"{NET}/{name}.tmp", "w") as file:
        file.write(content)
    os.replace(f"{NET}/{name}.tmp", f"{NET}/{name}")


applied = None
while True:
    listing = nft("-j", "list", "set", "inet", "hsbx", "denied")
    if listing.returncode == 0:
        publish("denied.json", listing.stdout)
    try:
        with open(f"{NET}/grants.json") as file:
            content = file.read()
    except FileNotFoundError:
        content = None
    if content is not None and content != applied:
        try:
            grants = list(json.loads(content)["grants"])
        except (ValueError, KeyError, TypeError):
            grants = []
        now = int(time.time())
        lines = ["flush set inet hsbx lan_allow"]
        for grant in grants:
            try:
                address = ipaddress.IPv4Address(grant["address"])
                expires = grant.get("expires")
            except (ValueError, KeyError, TypeError, AttributeError):
                continue
            if any(address in net for net in NEVER):
                continue
            if expires is None:
                lines.append(f"add element inet hsbx lan_allow {{ {address} }}")
            elif isinstance(expires, int) and expires > now:
                lines.append(
                    f"add element inet hsbx lan_allow {{ {address} timeout {expires - now}s }}"
                )
        if nft("-f", "-", stdin="\\n".join(lines) + "\\n").returncode == 0:
            publish("applied.json", content)
            applied = content
    time.sleep(0.5)
"""
