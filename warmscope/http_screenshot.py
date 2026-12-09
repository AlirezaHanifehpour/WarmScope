import asyncio
import contextlib
import hashlib
import re
import shutil
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from selenium import webdriver
from selenium.common.exceptions import WebDriverException
from selenium.webdriver.chrome.service import Service

from .targets import Target

BROWSER_BINARIES = (
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
)
DRIVER_BINARIES = ("chromedriver",)


@dataclass(frozen=True, slots=True)
class ScreenshotResult:
    target: Target
    path: Path | None
    error: str | None


class PageScreenshotter:
    def __init__(
        self,
        targets: Sequence[Target],
        output: Path,
        timeout: float = 20.0,
        concurrency: int = 4,
    ) -> None:
        self.targets = list(targets)
        self.output = output
        self.timeout = timeout
        self.concurrency = concurrency

    async def run(self) -> list[ScreenshotResult]:
        self.output.mkdir(parents=True, exist_ok=True)
        semaphore = asyncio.Semaphore(max(1, self.concurrency))
        outcomes = await asyncio.gather(
            *(self._capture(target, semaphore) for target in self.targets)
        )
        return list(outcomes)

    async def _capture(
        self,
        target: Target,
        semaphore: asyncio.Semaphore,
    ) -> ScreenshotResult:
        async with semaphore:
            return await asyncio.to_thread(self._capture_sync, target)

    def _capture_sync(self, target: Target) -> ScreenshotResult:
        path = self.output / f"{self._filename(target)}.png"
        driver: webdriver.Chrome | None = None

        try:
            driver = self._driver()
            driver.set_page_load_timeout(self.timeout)
            driver.set_window_size(1440, 900)
            self._load(driver, target)

            if not driver.save_screenshot(str(path)):
                return ScreenshotResult(
                    target=target,
                    path=None,
                    error="chromium did not write the screenshot",
                )

            return ScreenshotResult(target=target, path=path, error=None)
        except (WebDriverException, OSError) as exc:
            message = str(exc).splitlines()[0] or exc.__class__.__name__
            return ScreenshotResult(target=target, path=None, error=message)
        finally:
            if driver is not None:
                with contextlib.suppress(WebDriverException, OSError):
                    driver.quit()

    def _driver(self) -> webdriver.Chrome:
        options = webdriver.ChromeOptions()
        options.add_argument("--headless=new")
        options.add_argument("--no-sandbox")
        options.add_argument("--disable-dev-shm-usage")
        options.add_argument("--disable-gpu")
        options.add_argument("--disable-extensions")
        options.add_argument("--hide-scrollbars")
        options.add_argument("--ignore-certificate-errors")
        options.add_argument("--no-first-run")
        options.add_argument("--window-size=1440,900")
        options.add_argument("--log-level=3")

        browser = _find_binary(BROWSER_BINARIES)

        if browser is not None:
            options.binary_location = browser

        driver = _find_binary(DRIVER_BINARIES)
        service = Service(executable_path=driver) if driver is not None else Service()

        return webdriver.Chrome(options=options, service=service)

    def _load(self, driver: webdriver.Chrome, target: Target) -> None:
        last_error: WebDriverException | None = None

        for candidate in target.candidates:
            try:
                driver.get(candidate)
                return
            except WebDriverException as exc:
                last_error = exc

        if last_error is not None:
            raise last_error

        raise WebDriverException("unable to load page")

    def _filename(self, target: Target) -> str:
        parts = [target.host]

        if target.port is not None:
            parts.append(str(target.port))

        path = urlsplit(target.url).path.strip("/")

        if path:
            parts.append(path.replace("/", "_"))

        base = re.sub(r"[^A-Za-z0-9._-]+", "_", "_".join(parts)).strip("._")
        digest = hashlib.sha1(target.url.encode("utf-8")).hexdigest()[:8]

        return f"{(base or 'page')[:80]}_{digest}"


def _find_binary(names: Sequence[str]) -> str | None:
    for name in names:
        path = shutil.which(name)

        if path is not None:
            return path

    return None
