import asyncio
import ipaddress
import socket
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass
from datetime import datetime

from .targets import Target

ETH_P_ALL = 0x0003
ETH_P_IP = 0x0800
ETH_P_IPV6 = 0x86DD
VLAN_TYPES = (0x8100, 0x88A8, 0x9100)
MAX_FRAME_SIZE = 65535
IPV6_EXTENSION_HEADERS = (0, 43, 44, 60)


@dataclass(frozen=True, slots=True)
class Packet:
    timestamp: str
    protocol: str
    source_ip: str
    destination_ip: str
    source_port: int | None
    destination_port: int | None
    length: int

    @property
    def source(self) -> str:
        return _endpoint(self.source_ip, self.source_port)

    @property
    def destination(self) -> str:
        return _endpoint(self.destination_ip, self.destination_port)

    @property
    def line(self) -> str:
        return (
            f"{self.timestamp} {self.protocol:<6} "
            f"{self.source} -> {self.destination} {self.length}B"
        )


class PacketSniffer:
    def __init__(
        self,
        interface: str | None = None,
        targets: Sequence[Target] = (),
        count: int = 0,
    ) -> None:
        self.interface = interface
        self.targets = list(targets)
        self.count = count

    async def packets(self) -> AsyncIterator[str]:
        addresses = await self._resolve()
        sock = self._open_socket()
        loop = asyncio.get_running_loop()
        captured = 0

        try:
            while self.count == 0 or captured < self.count:
                frame, _ = await loop.sock_recvfrom(sock, MAX_FRAME_SIZE)
                packet = parse_packet(frame, _clock())

                if packet is None:
                    continue

                if addresses and not self._matches(packet, addresses):
                    continue

                captured += 1
                yield packet.line
        finally:
            sock.close()

    async def _resolve(self) -> set[str]:
        addresses: set[str] = set()
        loop = asyncio.get_running_loop()

        for target in self.targets:
            try:
                addresses.add(str(ipaddress.ip_address(target.host)))
                continue
            except ValueError:
                pass

            try:
                infos = await loop.getaddrinfo(
                    target.host,
                    None,
                    type=socket.SOCK_STREAM,
                )
            except OSError:
                continue

            addresses.update(info[4][0].split("%", 1)[0] for info in infos)

        return addresses

    def _open_socket(self) -> socket.socket:
        try:
            sock = socket.socket(
                socket.AF_PACKET,
                socket.SOCK_RAW,
                socket.htons(ETH_P_ALL),
            )
        except PermissionError as exc:
            raise PermissionError(
                "packet sniffing requires root privileges or CAP_NET_RAW"
            ) from exc
        except AttributeError as exc:
            raise OSError("packet sniffing is only supported on Linux") from exc

        if self.interface is not None:
            try:
                sock.bind((self.interface, 0))
            except OSError as exc:
                sock.close()
                raise OSError(
                    f"cannot bind to interface '{self.interface}': {exc}"
                ) from exc

        sock.setblocking(False)
        return sock

    def _matches(self, packet: Packet, addresses: set[str]) -> bool:
        return (
            packet.source_ip in addresses
            or packet.destination_ip in addresses
        )


def parse_packet(frame: bytes, timestamp: str) -> Packet | None:
    if len(frame) < 14:
        return None

    ether_type = int.from_bytes(frame[12:14], "big")
    offset = 14

    while ether_type in VLAN_TYPES:
        if len(frame) < offset + 4:
            return None

        ether_type = int.from_bytes(frame[offset + 2 : offset + 4], "big")
        offset += 4

    payload = frame[offset:]

    if ether_type == ETH_P_IP:
        return _parse_ipv4(payload, timestamp)

    if ether_type == ETH_P_IPV6:
        return _parse_ipv6(payload, timestamp)

    return None


def _parse_ipv4(data: bytes, timestamp: str) -> Packet | None:
    if len(data) < 20 or data[0] >> 4 != 4:
        return None

    header_length = (data[0] & 0x0F) * 4

    if header_length < 20 or len(data) < header_length:
        return None

    total_length = int.from_bytes(data[2:4], "big")

    if total_length < header_length:
        return None

    fragment_offset = int.from_bytes(data[6:8], "big") & 0x1FFF
    protocol_number = data[9]
    source = str(ipaddress.IPv4Address(data[12:16]))
    destination = str(ipaddress.IPv4Address(data[16:20]))
    transport = data[header_length:] if fragment_offset == 0 else b""
    protocol, source_port, destination_port = _transport(
        protocol_number,
        transport,
    )

    return Packet(
        timestamp=timestamp,
        protocol=protocol,
        source_ip=source,
        destination_ip=destination,
        source_port=source_port,
        destination_port=destination_port,
        length=total_length,
    )


def _parse_ipv6(data: bytes, timestamp: str) -> Packet | None:
    if len(data) < 40 or data[0] >> 4 != 6:
        return None

    payload_length = int.from_bytes(data[4:6], "big")
    source = str(ipaddress.IPv6Address(data[8:24]))
    destination = str(ipaddress.IPv6Address(data[24:40]))
    next_header, payload = _skip_ipv6_extensions(data[6], data, 40)
    protocol, source_port, destination_port = _transport(
        next_header,
        payload,
    )

    return Packet(
        timestamp=timestamp,
        protocol=protocol,
        source_ip=source,
        destination_ip=destination,
        source_port=source_port,
        destination_port=destination_port,
        length=40 + payload_length if payload_length else len(data),
    )


def _skip_ipv6_extensions(
    next_header: int,
    data: bytes,
    offset: int,
) -> tuple[int, bytes]:
    while next_header in IPV6_EXTENSION_HEADERS:
        if len(data) < offset + 2:
            return next_header, b""

        following_header = data[offset]
        header_length = 8 if next_header == 44 else (data[offset + 1] + 1) * 8

        if len(data) < offset + header_length:
            return next_header, b""

        next_header = following_header
        offset += header_length

    return next_header, data[offset:]


def _transport(
    protocol_number: int,
    payload: bytes,
) -> tuple[str, int | None, int | None]:
    if protocol_number in (6, 17):
        protocol = "tcp" if protocol_number == 6 else "udp"

        if len(payload) < 4:
            return protocol, None, None

        source_port = int.from_bytes(payload[0:2], "big")
        destination_port = int.from_bytes(payload[2:4], "big")
        return protocol, source_port, destination_port

    if protocol_number == 1:
        return "icmp", None, None

    if protocol_number == 58:
        return "icmp6", None, None

    return f"ip-{protocol_number}", None, None


def _endpoint(address: str, port: int | None) -> str:
    if port is None:
        return address

    if ":" in address:
        return f"[{address}]:{port}"

    return f"{address}:{port}"


def _clock() -> str:
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]
