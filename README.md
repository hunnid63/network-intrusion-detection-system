# Network-Based Intrusion Detection System (NIDS)

A Python/Flask academic Network Intrusion Detection System prototype using Scapy for packet inspection, MariaDB for alert storage, and a browser-based SOC-style dashboard for monitoring.

> **Project status:** recovered academic prototype — security hardening and reproducibility work are still in progress. This repository is not production-ready and must only be tested on systems and networks you own or are explicitly authorized to assess.

## What is included

- `app.py` — Flask login/dashboard routes, alerts API, and an embedded Scapy packet-capture thread.
- `sniffer.py` — a second, standalone Scapy packet-capture implementation with ICMP and TCP heuristics.
- `templates/` — login page and SOC Sentinel dashboard.
- `static/css/style.css` — stylesheet for the Flask application.
- `requirements.txt` — Python dependencies.

## Detection logic present in the recovered source

The source contains heuristic checks for:
- TCP SYN packets (port-probe heuristic).
- TCP NULL-flag packets.
- TCP XMAS-style FIN/PSH/URG flag combinations.
- ICMP echo requests in the standalone sniffer.

These are simple packet heuristics, not a comprehensive IDS engine. A single SYN packet is not sufficient evidence of malicious activity; thresholds, flow correlation, allowlists, and context-aware analysis would be needed for stronger detection.

## Architecture (as recovered)

```text
Network interface (currently hard-coded to loopback: lo)
                 |
          Scapy packet capture
             /        \\
     app.py sniffer   sniffer.py standalone
             \\        /
              MariaDB
                 |
          Flask /api/alerts
                 |
        SOC Sentinel dashboard
```

The two capture implementations are separate and currently overlap in purpose. They have not yet been consolidated or validated against a recovered database schema.

## Setup

The original `setup.sh` is intentionally not included in this public staging package because it overwrites the existing CSS, login template, and dashboard template before launching the application. The original `fix_db.sh` is also intentionally excluded because it attempts to configure MariaDB root authentication with an empty password.

A safe, reproducible setup guide cannot be completed until the original MariaDB schema and test credentials are recovered. Do not guess the schema or create replacement tables and assume they match the application.

At minimum, the recovered dependency list can be installed in a fresh virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

The application currently contains hard-coded database connection settings and a placeholder Flask secret. It will not be safe or reliably functional until configuration is moved to environment variables and the database schema/credentials are documented.

## Known limitations and security work required

See [`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md) for the source audit. Key issues include:
- Placeholder Flask secret key.
- Hard-coded MariaDB credentials; `app.py` and `sniffer.py` use different database accounts.
- Plaintext password comparison in the login query.
- Packet capture is hard-coded to `lo` (loopback).
- Duplicate packet-capture implementations.
- Broad exception handling can hide database logging failures.
- Dashboard inserts alert fields into HTML with `innerHTML`, creating a potential stored/reflected DOM XSS risk if database values are attacker-controlled.
- Database schema and sample data are not present in the supplied ZIP.
- No automated tests were included in the recovered ZIP.

## Responsible use

Only capture traffic on networks and devices for which you have explicit authorization. Do not use this project to monitor third-party networks without permission. The current code is an academic prototype and should not be exposed to the public internet.

## Recovery notes

This repository staging package was prepared from the supplied `ids_project_share.zip`. Original application files were retained without rewriting. Legacy shell helpers that can overwrite files or weaken database authentication were excluded from this staging package; keep the original ZIP as the untouched recovery copy.
