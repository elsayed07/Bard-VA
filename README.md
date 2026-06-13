# Bard Vulnerability Assessment

Bard Vulnerability Assessment (BVA) is a Python CLI proof of concept that combines
network reconnaissance utilities with LLM-assisted reporting. It wraps Nmap scans,
DNS enumeration, subdomain enumeration, and GeoIP lookup behind a terminal menu and
command-line interface.

> **Authorized use only:** run this tool only against systems you own or have
> explicit permission to test. The project is intended for security learning,
> lab environments, and defensive assessment workflows.

## Recruiter Snapshot

- **Domain:** Security tooling / Python automation
- **Problem:** Turn raw reconnaissance output into more readable assessment notes
- **Core skills shown:** CLI design, Python scripting, Nmap automation, DNS
  analysis, API integration, terminal UI with Rich
- **Project status:** Proof of concept. The AI provider integration uses Google's
  older Generative Language `text-bison-001` endpoint and should be modernized
  before production use.

## Features

- Nmap-based host and service scanning through `python-nmap`
- DNS record enumeration with `dnspython`
- Subdomain enumeration from a configurable wordlist
- GeoIP lookup for IP address context
- Rich-powered terminal menu and formatted output tables
- LLM-assisted summaries for Nmap and DNS results
- Five predefined Nmap scan profiles

## Tech Stack

- Python
- python-nmap
- dnspython
- requests
- python-dotenv
- Rich
- Google Generative Language API (`text-bison-001`, legacy)

## Project Structure

```text
bard_VA.py                  CLI entry point and interactive menu
commands/
  dns_recon.py              DNS enumeration and AI summary integration
  geo.py                    GeoIP lookup
  port_scanner.py           Nmap scan profiles and AI summary integration
  subdomain.py              Wordlist-based subdomain checks
lists/default.txt           Default subdomain wordlist
images/                     README screenshots
requirements.txt            Python dependencies
documentation.md            Additional notes
```

## Requirements

- Python 3.10+
- Nmap installed and available on your system path
- Dependencies from `requirements.txt`
- Google Generative Language API key for AI summaries
- Optional GeoIP lookup support through the included GeoIP command

## Setup

```bash
git clone https://github.com/elsayed07/Bard-VA.git
cd Bard-VA

python -m venv .venv
.venv\Scripts\activate  # Windows
# source .venv/bin/activate  # macOS/Linux

pip install -r requirements.txt
```

Create a `.env` file:

```env
BARD_API_KEY=
GEOIP_API_KEY=
```

## Usage

Show the Rich help menu:

```bash
python bard_VA.py --r help
```

Run the interactive menu:

```bash
python bard_VA.py --menu True
```

Run a scan directly:

```bash
# Nmap scan with a selected profile
python bard_VA.py --target "127.0.0.1" --scan nmap --profile 1

# DNS enumeration
python bard_VA.py --target "example.com" --scan dns

# Subdomain enumeration with default wordlist
python bard_VA.py --target "example.com" --scan sub

# Subdomain enumeration with custom wordlist
python bard_VA.py --target "example.com" --scan sub --list "path/to/wordlist.txt"

# GeoIP lookup
python bard_VA.py --target "8.8.8.8" --scan geo
```

## Nmap Profiles

| Profile | Description | Nmap options |
|---|---|---|
| `1` | Effective scan | `-Pn -sV -T4 -O -F` |
| `2` | Simple scan | `-Pn -T4 -A -v` |
| `3` | Low-power TCP/UDP scan | `-Pn -sS -sU -T4 -A -v` |
| `4` | Partial intense scan | `-Pn -p- -T4 -A -v` |
| `5` | Complete intense scan | `-Pn -sS -sU -T4 -A -PE -PP -PY -g 53 --script=vuln` |

## Screenshots

Nmap scan output:

![Nmap output](./images/nmap.png)

DNS scan output:

![DNS output](./images/dns.png)

Subdomain enumeration:

![Subdomain output](./images/sub.PNG)

GeoIP lookup:

![GeoIP output](./images/geo.PNG)

## Limitations

- The AI integration targets an older Google text-generation endpoint.
- The project is a proof of concept, not a hardened vulnerability-management
  platform.
- Scan output quality depends on local Nmap installation, network permissions,
  and target configuration.
- Some CLI and menu paths should be covered by tests before relying on the tool
  in serious workflows.

## What I Would Improve Next

- Replace the legacy AI endpoint with a current provider abstraction
- Add automated tests for scan-profile selection and parser behavior
- Add structured JSON report export
- Add a Docker-based lab target for safe local demos
- Add CI for linting and smoke tests
- Split the CLI, services, and output formatting into smaller modules

## License

MIT
