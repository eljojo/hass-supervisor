"""Test the rules enforcing a sandbox's access."""

from ipaddress import IPv4Address, IPv4Network

import pytest

from supervisor.sandboxes.egress import Access, egress_rules

HOST = IPv4Address("192.168.1.10")
SUBNETS = [IPv4Network("192.168.1.0/24"), IPv4Network("172.30.32.0/23")]


def _rules(**kwargs) -> str:
    return egress_rules(Access(**kwargs), [HOST], SUBNETS)


def _order(rules: str, *parts: str) -> list[int]:
    return [rules.index(part) for part in parts]


@pytest.mark.parametrize(
    ("internet", "present", "absent"),
    [
        pytest.param(
            "all", [], ["@hosts_allow accept", "add @refused_public"], id="all"
        ),
        pytest.param(
            "hosts",
            ["ip daddr @hosts_allow accept", "add @refused_public"],
            [],
            id="hosts",
        ),
        pytest.param(
            "none", ["add @refused_public"], ["ip daddr @hosts_allow accept"], id="none"
        ),
    ],
)
def test_internet_access(internet: str, present: list[str], absent: list[str]) -> None:
    """Test the whole internet is open, only answered names, or nothing."""
    rules = _rules(internet=internet)

    for part in present:
        assert part in rules
    for part in absent:
        assert part not in rules


def test_local_all_opens_host_subnets_never_docker() -> None:
    """Test local "all" opens the owner's subnets, never Docker's or the host."""
    rules = _rules(internet="none", local="all")

    assert "elements = { 192.168.1.0/24 }" in rules
    assert "172.30.32.0/23" not in rules.split("set local_nets")[1].split("}")[0]
    never, local = _order(
        rules, "ip daddr @never reject", "ip daddr @local_nets accept"
    )
    assert never < local


def test_local_granted_allows_given_and_granted() -> None:
    """Test local "granted" opens the given addresses and core's grants only."""
    rules = _rules(local="granted", allow=(IPv4Address("192.168.1.50"),))

    assert "ip daddr 192.168.1.50 accept" in rules
    assert "ip daddr @lan_allow accept" in rules
    assert "set local_nets" not in rules


def test_local_none_opens_nothing_private() -> None:
    """Test local "none" refuses every private address, recording each."""
    rules = _rules(internet="all", local="none")

    assert "@lan_allow accept" not in rules
    assert "@local_nets accept" not in rules
    assert "add @denied" in rules


def test_builder_reaches_the_internet_never_private() -> None:
    """Test the builder's user gets the internet whatever the guest's access."""
    rules = _rules(internet="none", local="none")

    never, builder_private, builder = _order(
        rules,
        "ip daddr @never reject",
        "meta skuid 1001 ip daddr @private4 reject",
        "meta skuid 1001 accept",
    )
    assert never < builder_private < builder


def test_guest_lookups_go_to_forwarder() -> None:
    """Test the guest's DNS is redirected to the namespace's forwarder."""
    rules = _rules(internet="hosts", hosts=("api.example.com",))

    assert "meta skuid 1000 ip daddr 127.0.0.11 udp dport 53 redirect to :5353" in rules
    assert "priority -110" in rules
