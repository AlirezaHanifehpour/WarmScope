import os
import sys
from collections.abc import Sequence
from pathlib import Path

COLOR_ENABLED = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"


def paint(text: str, code: str) -> str:
    return f"{code}{text}{RESET}" if COLOR_ENABLED else text


def heading(text: str) -> str:
    return paint(text, f"{BOLD}{CYAN}")


def success(text: str) -> str:
    return paint(text, GREEN)


def failure(text: str) -> str:
    return paint(text, RED)


def warning(text: str) -> str:
    return paint(text, YELLOW)


def muted(text: str) -> str:
    return paint(text, DIM)


def write_report(path: Path | None, lines: Sequence[str]) -> None:
    if path is None:
        return

    path.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(lines)

    if content:
        content += "\n"

    path.write_text(content, encoding="utf-8")
