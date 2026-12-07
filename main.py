
import asyncio
import aiohttp
import re
import argparse

parser = argparse.ArgumentParser()

parser.add_argument('--urls',help="Enter your URLs and separate with comma (,)",required=True)

args = parser.parse_args()

urls = args.urls

semaphore = asyncio.Semaphore(20)


def check_url(url):
    regex = re.compile(
        r"^(https?://)?[a-z0-9]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}$",
        re.IGNORECASE
    )

    return bool(regex.fullmatch(url))


def urls_seperator(urls_string):
    valid_urls = []

    for url in urls_string.split(","):
        cleaned_url = url.strip()

        if cleaned_url and check_url(cleaned_url):
            valid_urls.append(cleaned_url)

    return valid_urls


async def check_host(session, url):
    async with semaphore:
        try:
            if not url.startswith(("https://", "http://")):
                url = f"https://{url}"

            async with session.get(url) as response:
                if response.status == 200:
                    return str(response.url)

        except aiohttp.ClientConnectorDNSError as e:
            print(f"DNS Error: {e}")

        except asyncio.TimeoutError:
            print(f"Timeout: {url}")

        except aiohttp.ClientError as e:
            print(f"Connection Error: {e}")

        return None


async def main():
    result_urls = urls_seperator(urls)
    alive = []

    timeout = aiohttp.ClientTimeout(total=10)

    async with aiohttp.ClientSession(timeout=timeout) as session:
        tasks = [
            check_host(session, url)
            for url in result_urls
        ]

        for task in asyncio.as_completed(tasks):
            result = await task

            if result is not None:
                alive.append(result)

    print("\n\x1b[32mAlive URLs:\x1b[0m")
    for url in alive:
        print(url)


asyncio.run(main())

