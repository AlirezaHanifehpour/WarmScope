import argparse
import asyncio
import math
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from . import __version__
from .console import (
    failure,
    heading,
    muted,
    success,
    warning,
    write_report,
)
from .packet_sniffer import PacketSniffer
from .port_scanner import PortScanner
from .targets import Target, parse_ports, parse_targets

MODULES = ("urlcheck", "portscan", "screenshot", "psniff")


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc

    if number < 1:
        raise argparse.ArgumentTypeError("must be greater than zero")

    return number


def non_negative_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc

    if number < 0:
        raise argparse.ArgumentTypeError("must be zero or greater")

    return number


def positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number") from exc

    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be a finite number greater than zero")

    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="warmscope",
        description="Fast web reconnaissance toolkit.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  warmscope -m urlcheck -u example.com,example.org\n"
            "  warmscope -m portscan -u example.com -p 22,80,443,8000-8100\n"
            "  warmscope -m screenshot -u example.com -o screenshots\n"
            "  sudo warmscope -m psniff --interface eth0 -u example.com -n 20"
        ),
    )
    parser.add_argument(
        "-m",
        "--module",
        required=True,
        choices=MODULES,
        help="module to run",
    )
    parser.add_argument(
        "-u",
        "--urls",
        help="comma-separated targets used by the selected module",
    )
    parser.add_argument(
        "-p",
        "--port",
        help="portscan range, for example 80,443,8000-8100",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="report file, or screenshot directory when using screenshot",
    )
    parser.add_argument(
        "-c",
        "--concurrency",
        type=positive_int,
        help="simultaneous operations; module defaults apply when omitted",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=positive_float,
        help="operation timeout in seconds; module defaults apply when omitted",
    )
    parser.add_argument(
        "-n",
        "--count",
        type=non_negative_int,
        default=0,
        help="packet limit for psniff; zero captures until interrupted",
    )
    parser.add_argument(
        "--interface",
        help="network interface for psniff; all interfaces when omitted",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        targets = parse_targets(args.urls)
    except ValueError as exc:
        parser.error(str(exc))

    if args.module != "psniff" and not targets:
        parser.error(f"--urls is required for {args.module}")

    try:
        if args.module == "urlcheck":
            return run_urlcheck(args, targets)

        if args.module == "portscan":
            return run_portscan(args, targets)

        if args.module == "screenshot":
            return run_screenshot(args, targets)

        return run_psniff(args, targets)
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130
    except OSError as exc:
        print(failure(str(exc)), file=sys.stderr)
        return 1


def run_urlcheck(args: argparse.Namespace, targets: list[Target]) -> int:
    from .url_checker import URLChecker

    checker = URLChecker(
        targets=targets,
        concurrency=args.concurrency or 100,
        timeout=args.timeout or 5.0,
    )
    results = asyncio.run(checker.run())
    lines = [result.line for result in results]

    if not results:
        print(warning("No reachable URLs found"))
    else:
        print(heading(f"Reachable URLs: {len(results)}"))

        for result in results:
            status = f"{result.status:>3}"

            if result.status < 400:
                marker = success(status)
            elif result.status < 500:
                marker = warning(status)
            else:
                marker = failure(status)

            print(f"{marker} {result.url}")

    write_report(Path(args.output) if args.output else None, lines)
    return 0


def run_portscan(args: argparse.Namespace, targets: list[Target]) -> int:
    try:
        ports = parse_ports(args.port)
    except ValueError as exc:
        print(failure(str(exc)), file=sys.stderr)
        return 2

    scanner = PortScanner(
        targets=targets,
        ports=ports,
        concurrency=args.concurrency or 500,
        timeout=args.timeout or 1.0,
    )
    results = asyncio.run(scanner.run())
    lines = [result.line for result in results]

    if not results:
        print(warning("No open ports found"))
    else:
        print(heading(f"Open ports: {len(results)}"))

        for result in results:
            print(f"{success('open')} {result.line}")

    write_report(Path(args.output) if args.output else None, lines)
    return 0


def run_screenshot(args: argparse.Namespace, targets: list[Target]) -> int:
    from .http_screenshot import PageScreenshotter

    output = Path(args.output) if args.output else Path("screenshots")
    capture = PageScreenshotter(
        targets=targets,
        output=output,
        timeout=args.timeout or 20.0,
        concurrency=min(args.concurrency or 4, 4),
    )
    results = asyncio.run(capture.run())
    saved = sum(result.path is not None for result in results)

    print(heading(f"Screenshots: {saved}/{len(results)}"))

    for result in results:
        if result.path is not None:
            print(f"{success('saved')} {result.path}")
        else:
            print(f"{failure('failed')} {result.target.url}: {result.error}")

    return 0 if saved else 1


def run_psniff(args: argparse.Namespace, targets: list[Target]) -> int:
    sniffer = PacketSniffer(
        interface=args.interface,
        targets=targets,
        count=args.count,
    )
    output = Path(args.output) if args.output else None

    if output is None:
        captured = asyncio.run(stream_packets(sniffer, None))
    else:
        output.parent.mkdir(parents=True, exist_ok=True)

        with output.open("w", encoding="utf-8") as stream:
            captured = asyncio.run(stream_packets(sniffer, stream))

    print(muted(f"Captured {captured} packets"), file=sys.stderr)
    return 0


async def stream_packets(sniffer: PacketSniffer, stream: TextIO | None) -> int:
    captured = 0

    async for line in sniffer.packets():
        print(line, flush=True)

        if stream is not None:
            stream.write(f"{line}\n")
            stream.flush()

        captured += 1

    return captured
