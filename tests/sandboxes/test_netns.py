"""Test what runs in a sandbox's network namespace: the DNS forwarder and the grants."""

import json
import struct
from unittest.mock import AsyncMock, patch

import pytest

from supervisor.sandboxes import netns


def _query(name: str, qtype: int = netns.TYPE_A) -> bytes:
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return (
        struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        + labels
        + b"\0"
        + struct.pack("!HH", qtype, 1)
    )


def _response(query: bytes, addresses: list[tuple[str, int]]) -> bytes:
    _, _, end = netns.question(query)
    answers = b"".join(
        b"\xc0\x0c"
        + struct.pack("!HHIH", netns.TYPE_A, 1, ttl, 4)
        + bytes(int(part) for part in ip.split("."))
        for ip, ttl in addresses
    )
    return (
        query[:2]
        + struct.pack("!HHHHH", 0x8180, 1, len(addresses), 0, 0)
        + query[12:end]
        + answers
    )


def test_question_and_answers() -> None:
    """Test a query's name and a response's addresses are read."""
    query = _query("api.Example.com")
    assert netns.question(query)[:2] == ("api.example.com", netns.TYPE_A)

    reply = _response(query, [("93.184.216.34", 300), ("93.184.216.35", 30)])
    assert netns.answers(reply) == [("93.184.216.34", 300), ("93.184.216.35", 30)]


def test_refusal_is_no_such_name() -> None:
    """Test a refused name gets a well-formed NXDOMAIN for the same question."""
    query = _query("evil.example.org")
    reply = netns.refusal(query)

    assert reply[:2] == query[:2]
    (flags,) = struct.unpack_from("!H", reply, 2)
    assert flags & 0x0F == netns.RCODE_NXDOMAIN
    assert netns.question(reply)[0] == "evil.example.org"


@pytest.mark.parametrize(
    ("name", "permitted"),
    [
        ("api.example.com", True),
        ("example.net", True),
        ("cdn.example.net", True),
        ("example.com", False),
        ("api.example.com.evil.org", False),
        ("notexample.net", False),
    ],
)
def test_allowed(name: str, permitted: bool) -> None:
    """Test a name matches a host exactly, or anything under a "*." one."""
    assert netns.allowed(name, ["api.example.com", "*.example.net"]) is permitted


@pytest.mark.parametrize(
    ("internet", "name", "opened", "refused"),
    [
        pytest.param("hosts", "api.example.com", True, False, id="hosts, allowed"),
        pytest.param("hosts", "evil.example.org", False, True, id="hosts, refused"),
        pytest.param("all", "evil.example.org", False, False, id="all"),
    ],
)
async def test_forwarder(internet: str, name: str, opened: bool, refused: bool) -> None:
    """Test the forwarder answers what is allowed and opens what it answered."""
    forwarder = netns.Forwarder(internet, ["api.example.com"])
    query = _query(name)
    upstream = _response(query, [("93.184.216.34", 30), ("10.0.0.5", 30)])

    with (
        patch.object(
            netns.Forwarder, "_forward", AsyncMock(return_value=upstream)
        ) as forward,
        patch.object(netns, "nft") as nft,
    ):
        reply = await forwarder.resolve(query)

    assert (reply == netns.refusal(query)) is refused
    forward.assert_called_once() if not refused else forward.assert_not_called()
    assert forwarder.seen[name]["allowed"] is not refused
    if opened:
        # Answered addresses open for their TTL raised to a minute, plus a minute; never
        # a private one, which only the owner's grants open.
        nft.assert_called_once_with(
            "add",
            "element",
            "inet",
            "hsbx",
            "hosts_allow",
            "{ 93.184.216.34 timeout 120s }",
        )
    else:
        nft.assert_not_called()


def test_apply_grants() -> None:
    """Test core's grants become exactly these elements, never core's addresses."""
    content = json.dumps(
        {
            "grants": [
                {"address": "192.168.1.50", "expires": None},
                {"address": "192.168.1.51", "expires": 1300},
                {"address": "192.168.1.52", "expires": 900},
                {"address": "172.30.32.1", "expires": None},
                {"address": "not an address", "expires": None},
            ]
        }
    )

    assert netns.apply_grants(content, ["172.16.0.0/12"], now=1000).splitlines() == [
        "flush set inet hsbx lan_allow",
        "add element inet hsbx lan_allow { 192.168.1.50 }",
        "add element inet hsbx lan_allow { 192.168.1.51 timeout 300s }",
    ]
