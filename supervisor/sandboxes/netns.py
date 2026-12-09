"""What runs in a sandbox's network namespace, beside the guest, with NET_ADMIN only.

Plain standard library: the Supervisor runs this file's source with the Python of its own
image, and tests import it. Three duties, all from one process:

- A DNS forwarder for the guest's lookups, which the policy redirects here. It answers every
  name, or with internet "hosts" only the allowed ones, and adds each address it answered for
  an allowed name to the policy's hosts_allow set until the answer expires.
- The owner's grants: when core's grants.json changes, allow exactly those addresses, each
  until its expiry, and confirm by copying it to applied.json.
- What the guest did, for core: denied.json (private addresses refused), refused.json
  (public ones), seen.json (names looked up, what they resolved to, and whether allowed).

/net is the sandbox's folder in network/, which core reads and writes and the guest never
sees.
"""

import asyncio
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import struct
import subprocess
import time

NET = "/net"
DOCKER_DNS = ("127.0.0.11", 53)
LISTEN = ("127.0.0.1", 5353)
# An answer opens its addresses at least this long, and at most this long.
MIN_TTL = 60
MAX_TTL = 3600
MAX_SEEN = 500
TYPE_A = 1
RCODE_NXDOMAIN = 3


def question(packet: bytes) -> tuple[str, int, int]:
    """Return a DNS message's first question: its name, type, and where it ends."""
    labels = []
    offset = 12
    while True:
        length = packet[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0:
            raise ValueError("compressed name in a question")
        labels.append(packet[offset + 1 : offset + 1 + length].decode("ascii"))
        offset += 1 + length
    (qtype,) = struct.unpack_from("!H", packet, offset)
    return ".".join(labels).lower().rstrip("."), qtype, offset + 4


def _skip_name(packet: bytes, offset: int) -> int:
    while True:
        length = packet[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0:
            return offset + 2
        offset += 1 + length


def answers(packet: bytes) -> list[tuple[str, int]]:
    """Return the IPv4 addresses a DNS response holds, each with its TTL."""
    (count,) = struct.unpack_from("!H", packet, 6)
    _, _, offset = question(packet)
    found = []
    for _ in range(count):
        offset = _skip_name(packet, offset)
        rtype, _, ttl, length = struct.unpack_from("!HHIH", packet, offset)
        offset += 10
        if rtype == TYPE_A and length == 4:
            found.append((str(ipaddress.IPv4Address(packet[offset : offset + 4])), ttl))
        offset += length
    return found


def refusal(query: bytes) -> bytes:
    """Return the answer to a name the sandbox may not reach: no such name."""
    _, _, end = question(query)
    flags = 0x8180 | RCODE_NXDOMAIN
    return query[:2] + struct.pack("!HHHHH", flags, 1, 0, 0, 0) + query[12:end]


def allowed(name: str, hosts: list[str]) -> bool:
    """Return whether a name is one of the hosts, or under a "*." one."""
    for host in hosts:
        if host.startswith("*."):
            if name == host[2:] or name.endswith(host[1:]):
                return True
        elif name == host:
            return True
    return False


def nft(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    """Run nft against this namespace's policy."""
    return subprocess.run(
        ["nft", *args], input=stdin, capture_output=True, text=True, check=False
    )


def publish(name: str, content: str) -> None:
    """Write one of the files core reads, whole."""
    temporary = Path(NET, f"{name}.tmp")
    temporary.write_text(content, encoding="utf-8")
    temporary.replace(Path(NET, name))


class Forwarder:
    """Answer the guest's lookups through Docker's DNS, opening what is allowed."""

    def __init__(self, internet: str, hosts: list[str]) -> None:
        """Answer every name, or with internet "hosts" only those listed."""
        self.internet = internet
        self.hosts = hosts
        self.seen: dict[str, dict] = {}

    def permits(self, name: str) -> bool:
        """Return whether the guest may reach a name."""
        return self.internet == "all" or allowed(name, self.hosts)

    async def resolve(self, query: bytes) -> bytes:
        """Answer one query."""
        try:
            name, qtype, _ = question(query)
        except ValueError, IndexError, UnicodeDecodeError, struct.error:
            return b""
        permitted = self.permits(name)
        record = self.seen.setdefault(name, {"addresses": [], "allowed": permitted})
        record["last"] = int(time.time())
        if not permitted:
            return refusal(query)
        reply = await self._forward(query)
        if qtype == TYPE_A and reply:
            with contextlib.suppress(ValueError, IndexError, struct.error):
                found = answers(reply)
                record["addresses"] = sorted({ip for ip, _ in found})[:16]
                if self.internet == "hosts":
                    self._open(found)
        if len(self.seen) > MAX_SEEN:
            oldest = min(self.seen, key=lambda key: self.seen[key]["last"])
            del self.seen[oldest]
        return reply

    @staticmethod
    def _open(found: list[tuple[str, int]]) -> None:
        elements = ", ".join(
            f"{ip} timeout {min(max(ttl, MIN_TTL), MAX_TTL) + MIN_TTL}s"
            for ip, ttl in found
            if not ipaddress.IPv4Address(ip).is_private
        )
        if elements:
            nft("add", "element", "inet", "hsbx", "hosts_allow", f"{{ {elements} }}")

    @staticmethod
    async def _forward(query: bytes) -> bytes:
        loop = asyncio.get_running_loop()
        future: asyncio.Future[bytes] = loop.create_future()

        class Reply(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, addr: tuple) -> None:
                if not future.done():
                    future.set_result(data)

        transport, _ = await loop.create_datagram_endpoint(
            Reply, remote_addr=DOCKER_DNS
        )
        try:
            transport.sendto(query)
            return await asyncio.wait_for(future, 5)
        except TimeoutError:
            return b""
        finally:
            transport.close()


class _Udp(asyncio.DatagramProtocol):
    def __init__(self, forwarder: Forwarder) -> None:
        self.forwarder = forwarder
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        async def reply() -> None:
            if (answer := await self.forwarder.resolve(data)) and self.transport:
                self.transport.sendto(answer, addr)

        asyncio.get_running_loop().create_task(reply())


async def _tcp(
    forwarder: Forwarder, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    try:
        (length,) = struct.unpack("!H", await reader.readexactly(2))
        if answer := await forwarder.resolve(await reader.readexactly(length)):
            writer.write(struct.pack("!H", len(answer)) + answer)
            await writer.drain()
    except asyncio.IncompleteReadError, ConnectionError:
        pass
    finally:
        writer.close()


def apply_grants(content: str, never: list[str], now: int) -> str:
    """Return the nft commands that allow exactly the grants in core's grants.json."""
    networks = [ipaddress.ip_network(net) for net in never]
    try:
        grants = list(json.loads(content)["grants"])
    except ValueError, KeyError, TypeError:
        grants = []
    lines = ["flush set inet hsbx lan_allow"]
    for grant in grants:
        try:
            address = ipaddress.IPv4Address(grant["address"])
            expires = grant.get("expires")
        except ValueError, KeyError, TypeError, AttributeError:
            continue
        if any(address in net for net in networks):
            continue
        if expires is None:
            lines.append(f"add element inet hsbx lan_allow {{ {address} }}")
        elif isinstance(expires, int) and expires > now:
            lines.append(
                f"add element inet hsbx lan_allow {{ {address} timeout {expires - now}s }}"
            )
    return "\n".join(lines) + "\n"


async def _watch(forwarder: Forwarder, grants: bool, never: list[str]) -> None:
    applied = None
    while True:
        for name, set_name in (
            ("denied.json", "denied"),
            ("refused.json", "refused_public"),
        ):
            listing = nft("-j", "list", "set", "inet", "hsbx", set_name)
            if listing.returncode == 0:
                publish(name, listing.stdout)
        publish("seen.json", json.dumps(forwarder.seen, sort_keys=True))
        if grants:
            try:
                content = Path(NET, "grants.json").read_text(encoding="utf-8")
            except FileNotFoundError:
                content = None
            if content is not None and content != applied:
                if (
                    nft(
                        "-f", "-", stdin=apply_grants(content, never, int(time.time()))
                    ).returncode
                    == 0
                ):
                    publish("applied.json", content)
                    applied = content
        await asyncio.sleep(0.5)


async def main() -> None:
    """Serve the guest's lookups and watch the namespace, until stopped."""
    forwarder = Forwarder(
        os.environ["INTERNET"], [h for h in os.environ.get("HOSTS", "").split(",") if h]
    )
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(lambda: _Udp(forwarder), local_addr=LISTEN)
    server = await asyncio.start_server(
        lambda r, w: _tcp(forwarder, r, w), LISTEN[0], LISTEN[1]
    )
    async with server:
        await _watch(
            forwarder,
            os.environ.get("GRANTS") == "1",
            os.environ["NEVER"].split(","),
        )


if __name__ == "__main__":
    asyncio.run(main())
