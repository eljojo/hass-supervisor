"""Egress policy of a sandbox with network: the internet, never a private address.

Loaded in the sandbox's own network namespace before its guest starts; the guest has no
NET_ADMIN to change it. Docker's embedded DNS answers on loopback and forwards from outside
the namespace, so no resolver needs an exception. Every private and special-purpose IPv4
range is refused, which covers core and the Supervisor on every address they have.
"""

TABLE = "inet hsbx"

EGRESS_RULES = """\
table inet hsbx {
  set private4 {
    type ipv4_addr
    flags interval
    elements = {
      0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
      172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15,
      224.0.0.0/4, 240.0.0.0/4
    }
  }

  # What the guest tried and was refused, for core to ask the owner about.
  set denied {
    type ipv4_addr . inet_proto . inet_service
    flags dynamic, timeout
    timeout 10m
    size 1024
  }

  chain output {
    type filter hook output priority 0; policy accept;
    oif "lo" accept
    ct state established,related accept
    meta nfproto ipv6 drop
    ip daddr @private4 meta l4proto { tcp, udp } add @denied { ip daddr . meta l4proto . th dport }
    # Refused at once rather than dropped, so a flow fails fast.
    ip daddr @private4 reject with icmpx admin-prohibited
  }
}
"""
