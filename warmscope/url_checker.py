import asyncio
from collections.abc import Sequence
from dataclasses import dataclass

import aiohttp

from .targets import Target

USER_AGENT = "WarmScope/1.0"


@dataclass(frozen=True, slots=True)
class URLResult:
    target: Target
    url: str
    status: int

    @property
    def line(self) -> str:
        return f"{self.status} {self.url}"


class URLChecker:
    def __init__(
        self,
        targets: Sequence[Target],
        concurrency: int = 100,
        timeout: float = 5.0,
    ) -> None:
        self.targets = list(targets)
        self.concurrency = concurrency
        self.timeout = timeout

    async def run(self) -> list[URLResult]:
        semaphore = asyncio.Semaphore(self.concurrency)
        connector = aiohttp.TCPConnector(
            limit=self.concurrency,
            ttl_dns_cache=300,
            ssl=False,
        )
        timeout = aiohttp.ClientTimeout(
            total=self.timeout,
            sock_connect=self.timeout,
        )

        async with aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            headers={"User-Agent": USER_AGENT},
        ) as session:
            outcomes = await asyncio.gather(
                *(
                    self._check(session, semaphore, target)
                    for target in self.targets
                )
            )

        return sorted(
            (outcome for outcome in outcomes if outcome is not None),
            key=lambda outcome: outcome.url,
        )

    async def _check(
        self,
        session: aiohttp.ClientSession,
        semaphore: asyncio.Semaphore,
        target: Target,
    ) -> URLResult | None:
        async with semaphore:
            for candidate in target.candidates:
                try:
                    async with session.get(
                        candidate,
                        allow_redirects=True,
                    ) as response:
                        return URLResult(
                            target=target,
                            url=str(response.url),
                            status=response.status,
                        )
                except (
                    aiohttp.ClientError,
                    TimeoutError,
                    ValueError,
                    OSError,
                ):
                    continue

        return None
