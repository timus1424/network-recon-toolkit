# Network Recon Toolkit

A lightweight, modular Python CLI wrapper around **Nmap** for authorized network reconnaissance. Built using **only Python's standard library** — no third-party pip packages, database, GUI, or unnecessary dependencies.

> **Authorized Use Only:** Run this toolkit only against networks and hosts you own or have explicit permission to test.

## Features

- **Host Discovery (`discover`)** — Identifies live hosts on an IPv4/IPv6 address or CIDR network using `nmap -sn -oX -`.
- **Port Scanning (`scan`)** — Runs a TCP connect scan against the top 100 common ports on a single IP or hostname using `nmap -sT --top-ports 100 -oX -`.
- **Service & Version Detection (`services`)** — Probes open top-100 TCP ports using `nmap -sT -sV --top-ports 100 -oX -` and displays service names and versions.
- **Safe Execution & Validation** — Validates targets with `ipaddress` / strict hostname checks, invokes Nmap with argument lists (never `shell=True`), parses XML with `xml.etree.ElementTree`, and handles timeouts, missing Nmap, and invalid XML cleanly.

## Requirements

- **Python 3.10+** (verified on Python 3.14.6)
- **Nmap** installed and accessible on your `PATH` (verified on Nmap 7.99; macOS fallback checks `/opt/homebrew/bin/nmap` and `/usr/local/bin/nmap`)

## Setup (macOS)

```zsh
# Create and activate a dedicated virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Verify tools
python --version
which nmap && nmap --version | head -n 1
```

## Usage

Run commands from the project root with your virtual environment activated:

### 1. Host Discovery
```zsh
PYTHONPATH=src python -m recon.main discover --target 192.168.1.0/24
```
*(On macOS, prefix with `sudo` and `.venv/bin/python` for local ARP discovery, which catches devices that ignore ping probes: `sudo PYTHONPATH=src .venv/bin/python -m recon.main discover --target 192.168.1.0/24`.)*

### 2. Port Scan (Top 100 TCP Ports)
```zsh
PYTHONPATH=src python -m recon.main scan --target 192.168.1.1
```

### 3. Service & Version Detection
```zsh
PYTHONPATH=src python -m recon.main services --target 192.168.1.1
```

All three subcommands also accept:
- `--timeout <seconds>` (defaults: `60` for `discover`/`scan`, `120` for `services`).
- `--save txt` or `--save json` to save a timestamped report into `reports/`.

IPv6 targets automatically pass `-6` to Nmap. `reports/` and `output.txt` are gitignored so real scan outputs and local IPs stay on your machine and are never committed.

## Testing

```zsh
# Run offline unit tests (fast, mocked XML)
PYTHONPATH=src python -m unittest tests/test_utils.py -v

# Run real Nmap integration tests against 127.0.0.1
PYTHONPATH=src python -m unittest tests/test_integration.py -v

# Run everything
PYTHONPATH=src python -m unittest discover -s tests -v
```

## Project Structure

```text
network-recon-toolkit/
├── docs/
│   └── screenshots/
│       ├── 01_host_discovery_live_scan.png
│       ├── 02_host_discovery_unit_tests.png
│       ├── 03_port_scan_unit_tests.png
│       └── 04_port_scan_live_scan.png
├── reports/
│   └── .gitkeep
├── src/
│   └── recon/
│       ├── __init__.py
│       ├── discovery.py    # Host discovery (-sn) and XML parsing
│       ├── main.py         # CLI parser and report formatting
│       ├── scanner.py      # Port scan (-sT), service detection (-sV), XML parsing
│       └── utils.py        # Target validation, Nmap lookup, IP sorting
├── tests/
│   ├── test_integration.py # Real Nmap XML verification against 127.0.0.1
│   └── test_utils.py       # Offline unit tests
├── .gitignore
├── README.md
└── struct.md
```

## Screenshots

### Host Discovery (Live Scan)
![Host discovery live scan](docs/screenshots/01_host_discovery_live_scan.png)

### Host Discovery Unit Tests
![Host discovery unit tests](docs/screenshots/02_host_discovery_unit_tests.png)

### Port Scan Unit Tests
![Port scan unit tests](docs/screenshots/03_port_scan_unit_tests.png)

### Port Scan (Live Scan)
![Port scan live scan](docs/screenshots/04_port_scan_live_scan.png)

## Roadmap

- [x] Environment verification & virtual environment setup
- [x] Host discovery (`discover`)
- [x] TCP connect port scanning (`scan`)
- [x] Service and version detection (`services`)
- [x] Real Nmap XML integration test
- [x] README documentation
- [ ] Saved report export (`reports/`)
