# WarmScope

**Fast, asynchronous reconnaissance for web targets.**

WarmScope is a compact command-line toolkit for authorized security testing. It combines URL liveness checks, TCP port scanning, headless Chromium screenshots, and live packet inspection in one small Python project.

![Python](https://img.shields.io/badge/python-3.10%2B-blue?style=flat-square)
![Platform](https://img.shields.io/badge/platform-linux-lightgrey?style=flat-square)
![Dependencies](https://img.shields.io/badge/dependencies-aiohttp%20%7C%20selenium-informational?style=flat-square)

> **Authorized use only.** Scan and capture traffic only on systems you own or have explicit permission to test.

## Features

- **Concurrent URL checking** with HTTP/HTTPS fallback, redirect following, and tolerant TLS handling.
- **Async TCP port scanning** with custom ranges, service labels, and high concurrency.
- **Headless Chromium screenshots** with isolated browser sessions and deterministic filenames.
- **Live packet inspection** for IPv4, IPv6, TCP, UDP, and ICMP on Linux.
- **Clean terminal output** with optional text reports and screenshot directories.
- **Lazy module loading** so startup stays fast even when Selenium is installed.

## Modules

| Module | What it does | Output |
| --- | --- | --- |
| `urlcheck` | Checks which targets respond over HTTP or HTTPS | Status code and final URL |
| `portscan` | Finds open TCP ports on one or more hosts | `host:port` with a service label |
| `screenshot` | Captures browser screenshots in headless Chromium | PNG files in an output directory |
| `psniff` | Captures and decodes live network packets | Timestamped packet lines |

## Requirements

- Python 3.10 or newer
- Linux for `psniff`
- Chromium or Google Chrome plus a matching `chromedriver` for `screenshot`
- `aiohttp` and `selenium`

## Installation

```bash
git clone https://github.com/your-user/warmscope.git
cd warmscope

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Verify the installation:

```bash
python -m warmscope --help
```

You can also run the entry point directly:

```bash
python main.py --help
```

### Chromium setup

WarmScope auto-detects `chromium`, `chromium-browser`, `google-chrome`, and `google-chrome-stable`, along with `chromedriver`.

On Arch Linux:

```bash
sudo pacman -S chromium chromedriver
```

On Debian or Ubuntu:

```bash
sudo apt install chromium chromium-driver
```

## Quick start

Check URL availability:

```bash
python -m warmscope -m urlcheck -u example.com,example.org
```

Scan common ports:

```bash
python -m warmscope -m portscan -u example.com
```

Scan a custom port range:

```bash
python -m warmscope -m portscan -u example.com -p 22,80,443,8000-8100
```

Capture screenshots:

```bash
python -m warmscope -m screenshot -u example.com -o screenshots
```

Inspect live traffic for a host:

```bash
sudo python -m warmscope -m psniff --interface eth0 -u example.com -n 20
```

## Usage

```text
usage: warmscope [-h] -m {urlcheck,portscan,screenshot,psniff} [-u URLS]
                 [-p PORT] [-o OUTPUT] [-c CONCURRENCY] [-t TIMEOUT]
                 [-n COUNT] [--interface INTERFACE] [-V]
```

| Option | Description | Default |
| --- | --- | --- |
| `-m`, `--module` | Module to run | Required |
| `-u`, `--urls` | Comma-separated hosts, IPs, or URLs | Required except for `psniff` |
| `-p`, `--port` | Ports or ranges, such as `22,80,443,8000-8100` | Built-in common port list |
| `-o`, `--output` | Report file, or output directory for `screenshot` | `screenshots/` for screenshots |
| `-c`, `--concurrency` | Simultaneous operations | Module-specific |
| `-t`, `--timeout` | Per-operation timeout in seconds | Module-specific |
| `-n`, `--count` | Packet limit for `psniff`; `0` means unlimited | `0` |
| `--interface` | Network interface for `psniff` | All interfaces |
| `-V`, `--version` | Print the version and exit | |

### Module defaults

| Module | Concurrency | Timeout |
| --- | --- | --- |
| `urlcheck` | 100 | 5 seconds |
| `portscan` | 500 | 1 second |
| `screenshot` | 4 | 20 seconds |
| `psniff` | Not applicable | Not applicable |

## Module details

### `urlcheck`

Targets can be bare hosts, IP addresses, or full URLs. If no scheme is supplied, WarmScope tries HTTPS first and falls back to HTTP. Redirects are followed, and the final URL is reported.

```bash
python -m warmscope -m urlcheck -u example.com,https://example.org,127.0.0.1:8080 -o alive.txt
```

Example output:

```text
Reachable URLs: 2
200 https://example.com/
200 https://example.org/
```

### `portscan`

The scanner resolves each host once, then probes ports with asynchronous TCP connections. Custom port specifications support single ports, comma-separated lists, and ranges.

```bash
python -m warmscope -m portscan -u example.com,example.org -p 1-1024 -c 800 -t 0.8 -o ports.txt
```

Example output:

```text
Open ports: 3
open example.com:22 (ssh)
open example.com:80 (http)
open example.com:443 (https)
```

The built-in port list covers common services such as SSH, HTTP, HTTPS, databases, container APIs, and remote administration ports.

### `screenshot`

Each target is loaded in a headless Chromium session and saved as a PNG. Screenshot workers are capped at four concurrent browser sessions to keep memory usage predictable.

```bash
python -m warmscope -m screenshot -u example.com,https://example.org -o screenshots
```

Example output:

```text
Screenshots: 2/2
saved screenshots/example.com_4f3c9a81.png
saved screenshots/example.org_12b91d0e.png
```

Filenames include the host, optional port, URL path, and a short hash so different pages do not overwrite each other.

### `psniff`

Packet capture uses Linux `AF_PACKET` raw sockets and requires root or `CAP_NET_RAW`. If targets are supplied, only packets whose source or destination matches a resolved target address are printed.

```bash
sudo python -m warmscope -m psniff --interface eth0 -u example.com -n 25
sudo python -m warmscope -m psniff --interface eth0 -o capture.txt
```

Example output:

```text
12:04:18.221 tcp    10.0.0.7:51432 -> 93.184.216.34:443 74B
12:04:18.235 tcp    93.184.216.34:443 -> 10.0.0.7:51432 1514B
12:04:18.512 udp    10.0.0.7:5353 -> 8.8.8.8:53 96B
```

Press `Ctrl+C` to stop an unlimited capture. The packet count is printed to stderr so stdout stays pipe-friendly.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The requested scan completed |
| `1` | Runtime failure, permission error, or no screenshots captured |
| `2` | Invalid arguments, targets, or port specifications |
| `130` | Interrupted with `Ctrl+C` |

## Project structure

```text
warmscope/
├── main.py
├── requirements.txt
├── README.md
└── warmscope/
    ├── __init__.py
    ├── __main__.py
    ├── cli.py
    ├── console.py
    ├── http_screenshot.py
    ├── packet_sniffer.py
    ├── port_scanner.py
    ├── targets.py
    └── url_checker.py
```

## Design notes

- Targets are normalized in one place so every module sees the same host, port, and URL data.
- URL checks and port scans run on the asyncio event loop with bounded concurrency.
- Port scanning resolves each hostname once instead of once per port.
- Screenshots and Selenium sessions run in worker threads with a hard concurrency cap.
- The packet sniffer parses Ethernet, VLAN, IPv4, IPv6 extension headers, TCP, UDP, and ICMP.
- Heavy dependencies are imported only when their module is selected.

## Limitations

- `portscan` performs TCP connect scans, not SYN or stealth scans.
- `urlcheck` reports HTTP responses; it does not analyze page content.
- `screenshot` depends on a locally installed Chromium-compatible browser and driver.
- `psniff` is Linux-only and filters in user space, so very high traffic rates may cause packet loss.
- Fragmented IPv4 transport headers and uncommon IPv6 extension chains are decoded conservatively.

## Contributing

Contributions are welcome.

1. Fork the repository and create a focused branch.
2. Keep changes typed, readable, and consistent with the existing module boundaries.
3. Test the affected modules against a local target before opening a pull request.
4. Describe the behavior change clearly in the pull request.

For bugs, include the command used, the expected result, the actual result, and your Python and OS versions.

## Disclaimer

WarmScope is intended for education, research, and authorized security assessment. You are responsible for complying with all applicable laws and with the rules of any network you access. The author assumes no liability for misuse or damage caused by this software.

## License

No license file is included yet. Add a license before distributing this project publicly.
