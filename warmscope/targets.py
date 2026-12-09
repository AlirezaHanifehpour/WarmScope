import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

DEFAULT_SCHEME = "https"

DEFAULT_PORTS: tuple[int, ...] = (
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    111,
    135,
    139,
    143,
    443,
    445,
    587,
    993,
    995,
    1433,
    1723,
    2049,
    2375,
    2376,
    3000,
    3306,
    3389,
    4444,
    5000,
    5432,
    5900,
    6379,
    8000,
    8080,
    8443,
    8888,
    9000,
    9200,
    27017,
)

HOST_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class Target:
    host: str
    url: str
    scheme: str | None
    port: int | None

    @property
    def candidates(self) -> tuple[str, ...]:
        if self.scheme is not None:
            return (self.url,)
        return (self.url, self.url.replace("https://", "http://", 1))


def parse_target(value: str) -> Target:
    token = value.strip()

    if not token:
        raise ValueError("empty target")

    explicit_scheme = "://" in token
    raw_url = token if explicit_scheme else f"{DEFAULT_SCHEME}://{token}"
    parts = urlsplit(raw_url)

    if parts.scheme not in {"http", "https"}:
        raise ValueError(f"unsupported scheme in target '{token}'")

    host = (parts.hostname or "").rstrip(".").lower()

    if not host:
        raise ValueError(f"missing host in target '{token}'")

    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"invalid port in target '{token}'") from exc

    validate_host(host, token)
    netloc = build_netloc(
        username=parts.username,
        password=parts.password,
        host=host,
        port=port,
    )
    normalized = urlunsplit(
        (
            parts.scheme.lower(),
            netloc,
            parts.path or "/",
            parts.query,
            parts.fragment,
        )
    )

    return Target(
        host=host,
        url=normalized,
        scheme=parts.scheme.lower() if explicit_scheme else None,
        port=port,
    )


def parse_targets(value: str | None) -> list[Target]:
    if value is None:
        return []

    targets: list[Target] = []
    seen: set[str] = set()

    for token in value.split(","):
        if not token.strip():
            continue

        target = parse_target(token)
        key = target.url

        if key not in seen:
            seen.add(key)
            targets.append(target)

    return targets


def parse_ports(value: str | None) -> list[int]:
    if value is None or not value.strip():
        return list(DEFAULT_PORTS)

    ports: set[int] = set()

    for token in value.split(","):
        token = token.strip()

        if not token:
            continue

        if "-" in token:
            bounds = token.split("-", 1)

            try:
                start = int(bounds[0])
                end = int(bounds[1])
            except ValueError as exc:
                raise ValueError(f"invalid port range '{token}'") from exc

            if start > end:
                raise ValueError(f"port range '{token}' is reversed")

            if start < 1 or end > 65535:
                raise ValueError(f"port range '{token}' is outside 1-65535")

            ports.update(range(start, end + 1))
            continue

        try:
            port = int(token)
        except ValueError as exc:
            raise ValueError(f"invalid port '{token}'") from exc

        if port < 1 or port > 65535:
            raise ValueError(f"port '{port}' is outside 1-65535")

        ports.add(port)

    if not ports:
        raise ValueError("no ports specified")

    return sorted(ports)


def build_netloc(
    username: str | None,
    password: str | None,
    host: str,
    port: int | None,
) -> str:
    credentials = ""

    if username is not None:
        credentials = username

        if password is not None:
            credentials += f":{password}"

        credentials += "@"

    display_host = f"[{host}]" if ":" in host else host
    port_suffix = f":{port}" if port is not None else ""

    return f"{credentials}{display_host}{port_suffix}"


def validate_host(host: str, token: str) -> None:
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass

    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"invalid host in target '{token}'") from exc

    if not HOST_PATTERN.fullmatch(ascii_host):
        raise ValueError(f"invalid host '{host}' in target '{token}'")
