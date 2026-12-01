
<div align="center">


# 🦅 BLACK HAWKEYE

### Version 3.0.0

**ALL-IN-ONE INFORMATION GATHERING & VULNERABILITY ASSESSMENT TOOLKIT**

![Python](https://img.shields.io/badge/Python-3-blue)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-black)
![Version](https://img.shields.io/badge/Version-3.0.0-red)
![License](https://img.shields.io/badge/License-MIT-green)

**Developer: Nur Mohammad**

**Codename: Elliot**

</div>

---





# BLACK HAWKEYE v3.0.0

An interactive, authorization-first reconnaissance and basic security-assessment console designed for Kali Linux, with a colored hacker-style terminal interface. The runtime uses Python's standard library; optional development tools are pytest and Ruff.

> **Authorization required.** Use this tool only on systems you own or have explicit written permission to assess. The `scan` command requires `--authorized` as an acknowledgement. This flag is not proof of permission and does not make unauthorized activity lawful.

## Features

- DNS resolution and a small configurable common-subdomain check
- HTTP response metadata and recommended security-header observations
- Conservative TCP connect checks against a configured port allowlist
- TLS certificate validation and metadata inspection
- Non-invasive interpretation of selected exposed services
- SQLite scan history and entry-point plugin loading
- Escaped HTML, plain-text, and JSON reports
- Interactive menu, ANSI terminal styling, and scan-history viewer
- No runtime third-party dependencies

## Kali Linux installation

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git
# Extract/clone this project, then enter its directory:
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
black-hawkeye --version
# Launch the interactive RedHawk-inspired terminal menu
black-hawkeye
# Or explicitly launch the menu
black-hawkeye menu
```

For development and tests:

```bash
python -m pip install -e '.[dev]'
pytest
ruff check .
```

## Usage

```bash
# Scan only a host you own or are authorized to assess
black-hawkeye scan example.com --authorized --config examples/config.json --out reports

# View local history
black-hawkeye history --limit 10

# Direct CLI scan (explicit authorization acknowledgement required)
black-hawkeye scan example.com --authorized
```

Reports are written as `reports/<target>.html`, `.txt`, and `.json`. The default SQLite database is `~/.local/share/black-hawkeye/scans.db`.

## Configuration

See [`examples/config.json`](examples/config.json). The scanner validates timeout, worker count, port range, and response-size limits. The built-in port list is intentionally small; do not use this tool for broad Internet scanning.

## Plugins

Install a Python distribution that declares an entry point in the `black_hawkeye.plugins` group. Each plugin must expose a callable with signature `(target: str, result: ScanResult, config: ScanConfig) -> None`. Plugins execute with the current user's permissions; review third-party plugin source before installing it.

## Limitations

This is a lightweight assessment framework, not a vulnerability scanner or penetration-testing suite. DNS enumeration is limited to configured labels; WHOIS, passive third-party intelligence, exploit validation, authenticated testing, and full web crawling are intentionally not included in this first release. Network results depend on DNS, routing, firewall policy, and target configuration.

## Project layout

```text
black-hawkeye-v3/
├── black_hawkeye/       # CLI, engine, modules, storage, reports
├── tests/               # Automated unit tests
├── examples/            # Sample configuration and report
├── .github/workflows/   # CI workflow
├── pyproject.toml
├── requirements.txt
├── LICENSE
├── CONTRIBUTING.md
├── SECURITY.md
└── CHANGELOG.md
```

## License

MIT. See [LICENSE](LICENSE).
