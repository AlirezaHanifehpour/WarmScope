import asyncio
import contextlib
import ipaddress
import socket
from collections.abc import Sequence
from dataclasses import dataclass

from .console import warning
from .targets import Target

SERVICE_NAMES: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    69: "tftp",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    123: "ntp",
    135: "msrpc",
    137: "netbios",
    138: "netbios",
    139: "netbios",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "smb",
    465: "smtps",
    514: "syslog",
    587: "submission",
    636: "ldaps",
    873: "rsync",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1433: "mssql",
    1521: "oracle",
    1723: "pptp",
    2049: "nfs",
    2375: "docker",
    2376: "docker-tls",
    3000: "web",
    3306: "mysql",
    3389: "rdp",
    4444: "metasploit",
    5000: "web",
    5432: "postgresql",
    5672: "rabbitmq",
    5900: "vnc",
    5985: "winrm",
    5986: "winrm-tls",
    6379: "redis",
    6443: "kubernetes",
    8000: "web",
    8080: "http-alt",
    8443: "https-alt",
    8888: "web",
    9000: "web",
    9090: "web",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
}


@dataclass(frozen=True, slots=True)
class PortResult:
    host: str
    port: int

    @property
    def line(self) -> str:
        service = SERVICE_NAMES.get(self.port)
        endpoint = f"{self.host}:{self.port}"
        return f"{endpoint} ({service})" if service is not None else endpoint


class PortScanner:
    def __init__(
        self,
        targets: Sequence[Target],
        ports: Sequence[int],
        concurrency: int = 500,
        timeout: float = 1.0,
    ) -> None:
        self.targets = list(targets)
        self.ports = list(ports)
        self.concurrency = concurrency
        self.timeout = timeout

    async def run(self) -> list[PortResult]:
        jobs = await self._jobs()

        if not jobs:
            return []

        queue: asyncio.Queue[tuple[Target, str, int] | None] = asyncio.Queue()
        results: list[PortResult] = []
        seen: set[tuple[str, int]] = set()

        for job in jobs:
            queue.put_nowait(job)

        worker_count = min(max(1, self.concurrency), len(jobs))
        workers = [
            asyncio.create_task(self._worker(queue, results, seen))
            for _ in range(worker_count)
        ]

        await queue.join()

        for _ in workers:
            queue.put_nowait(None)

        await asyncio.gather(*workers)

        return sorted(results, key=lambda result: (result.host, result.port))

    async def _jobs(self) -> list[tuple[Target, str, int]]:
        resolved = await asyncio.gather(
            *(self._resolve(target.host) for target in self.targets)
        )
        jobs: list[tuple[Target, str, int]] = []

        for target, addresses in zip(self.targets, resolved):
            if not addresses:
                warning(f"Cannot resolve {target.host}")
                continue

            for port in self.ports:
                for address in addresses:
                    jobs.append((target, address, port))

        return jobs

    async def _resolve(self, host: str) -> list[str]:
        try:
            ipaddress.ip_address(host)
            return [host]
        except ValueError:
            pass

        loop = asyncio.get_running_loop()

        try:
            infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror:
            return []

        return list(dict.fromkeys(info[4][0] for info in infos))

    async def _worker(
        self,
        queue: asyncio.Queue[tuple[Target, str, int] | None],
        results: list[PortResult],
        seen: set[tuple[str, int]],
    ) -> None:
        while True:
            job = await queue.get()

            try:
                if job is None:
                    return

                target, address, port = job

                if not await self._is_open(address, port):
                    continue

                key = (target.host, port)

                if key in seen:
                    continue

                seen.add(key)
                results.append(PortResult(host=target.host, port=port))
            finally:
                queue.task_done()

    async def _is_open(self, address: str, port: int) -> bool:
        writer: asyncio.StreamWriter | None = None

        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(address, port),
                timeout=self.timeout,
            )
            return True
        except (OSError, TimeoutError):
            return False
        finally:
            if writer is not None:
                writer.close()
                with contextlib.suppress(OSError):
                    await writer.wait_closed()
