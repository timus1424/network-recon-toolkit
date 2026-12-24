# Project Structure

## Initial planned structure

```text
network-recon-toolkit/
│
├── src/
│   └── recon/
│       ├── __init__.py
│       ├── main.py
│       ├── discovery.py
│       ├── scanner.py
│       └── utils.py
│
├── reports/
│   └── .gitkeep
│
├── tests/
│   └── test_utils.py
│
├── .gitignore
├── requirements.txt
├── README.md
└── LICENSE
```

## Present structure

Matches the project structure in `README.md` (excluding gitignored items such as `.venv/`, `__pycache__/`, `.DS_Store`, `output.txt`, and generated files inside `reports/`).

```text
network-recon-toolkit/
├── docs/
│   ├── mocked_sample_output.txt
│   └── screenshots/
│       ├── 01_host_discovery_live_scan.png
│       ├── 02_host_discovery_unit_tests.png
│       ├── 03_port_scan_unit_tests.png
│       ├── 04_port_scan_live_scan.png
│       └── 05_version_scan_live_scan.png
├── reports/
│   └── .gitkeep
├── src/
│   └── recon/
│       ├── __init__.py
│       ├── discovery.py
│       ├── main.py
│       ├── reporting.py
│       ├── scanner.py
│       └── utils.py
├── tests/
│   ├── test_integration.py
│   └── test_utils.py
├── .gitignore
├── README.md
└── struct.md
```
