# HoneyShield - Multi-Protocol Honeypot & Threat Intelligence Platform

![Python](https://img.shields.io/badge/Python-3.11+-blue?style=flat-square&logo=python)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square&logo=docker)
![Paramiko](https://img.shields.io/badge/SSH-Paramiko-2EA44F?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square)

HoneyShield is a multi-protocol honeypot that exposes SSH, HTTP, and FTP-like services, records attack attempts, enriches source IPs with geolocation data, and displays the results in a real-time dashboard.

The SSH service now uses [Paramiko](https://www.paramiko.org/) to behave like an actual SSH server instead of only sending a fake banner. This allows HoneyShield to capture password and public-key authentication attempts more realistically while still rejecting every login.

---

## Dashboard Preview

![Dashboard Screenshot](docs/dashboard-preview.png)

Dashboard showing a live attack map, credential brute-force attempts, protocol breakdown, and attack timeline.

---

## Features

- Real SSH honeypot powered by Paramiko
- Password and public-key SSH authentication capture
- Persistent generated SSH host key stored in `logs/ssh_host_key`
- HTTP honeypot that captures paths, user agents, Basic Auth, and POST body samples
- FTP honeypot that captures `USER` and `PASS` attempts
- Append-only JSONL event log
- IP geolocation enrichment through `ip-api.com`
- Static dashboard with Leaflet.js and Chart.js
- Docker Compose setup for honeypot, analyzer, and dashboard services
- Demo data generator for local testing

---

## Architecture

```text
+-------------------+      +-------------------+      +-------------------+
|    honeypot.py    |      |    analyzer.py    |      |  dashboard.html   |
|                   |      |                   |      |                   |
|  SSH :22          | ---> |  Geo enrichment   | ---> |  Leaflet map      |
|  HTTP :80         |      |  Stats generation |      |  Chart.js graphs  |
|  FTP :21          |      |  JSON output      |      |  Live event feed  |
+-------------------+      +-------------------+      +-------------------+
        |                          |                          |
        v                          v                          v
 logs/events.jsonl          logs/analysis.json          nginx :3000
```

### Components

| Component | Description |
| --- | --- |
| `honeypot.py` | Multi-threaded SSH/HTTP/FTP honeypot. SSH uses Paramiko when installed. |
| `analyzer.py` | Reads raw events, enriches IPs with geolocation, computes statistics, and writes dashboard data. |
| `dashboard.html` | Single-file dashboard using Leaflet.js and Chart.js. |
| `docker-compose.yml` | Runs the honeypot, analyzer, and dashboard containers. |

---

## Tech Stack

- Python 3.11+
- Paramiko for SSH server behavior
- Docker and Docker Compose
- HTML/CSS/JavaScript
- Chart.js
- Leaflet.js
- JSONL / JSON
- Multithreading
- Socket programming

---

## Requirements

For local development:

```bash
python -m pip install paramiko
```

Paramiko is optional at import time because `honeypot.py` has a fallback mode. Without Paramiko, the SSH honeypot only sends an OpenSSH-style banner, logs the connection, and closes it. Install Paramiko to capture real SSH credential attempts.

For Docker usage, make sure the image installs Paramiko. If the Dockerfile does not install dependencies yet, add a dependency install step or a `requirements.txt` containing:

```text
paramiko
```

---

## Quick Start

### Option A - Docker Compose

```bash
git clone https://github.com/estebanlautaro/HoneyShield.git
cd HoneyShield

docker compose up -d
docker compose logs -f
```

Open the dashboard:

```bash
http://localhost:3000
```

Default exposed ports:

| Service | Host port | Container port |
| --- | ---: | ---: |
| SSH honeypot | `2222` | `22` |
| HTTP honeypot | `8080` | `80` |
| FTP honeypot | `2121` | `21` |
| Dashboard | `3000` | `80` |

### Option B - Local Development

Install the SSH dependency:

```bash
python -m pip install paramiko
```

Start the honeypot:

```bash
python honeypot.py
```

In another terminal, run the analyzer:

```bash
python analyzer.py watch 30
```

Open `dashboard.html` directly in your browser, or serve it with any static file server.

### Demo Data

Generate sample events and analysis output:

```bash
python analyzer.py demo 500
```

---

## Configuration

Edit the host-side port bindings in `docker-compose.yml`:

```yaml
ports:
  - "2222:22"   # SSH honeypot
  - "8080:80"   # HTTP honeypot
  - "2121:21"   # FTP honeypot
```

Run the analyzer in watch mode to refresh `logs/analysis.json` every N seconds:

```bash
python analyzer.py watch 60
```

---

## Honeypot Behavior

### SSH

When Paramiko is installed, HoneyShield starts a real SSH server transport:

- Presents an OpenSSH-like server version: `SSH-2.0-OpenSSH_8.9p1`
- Generates a persistent RSA host key at `logs/ssh_host_key`
- Accepts password and public-key authentication attempts for logging
- Captures attempted usernames and passwords
- Captures public-key type and fingerprint
- Rejects every authentication attempt
- Does not open an interactive shell or execute commands

If Paramiko is missing, SSH falls back to banner-only mode and logs a connection event with a note telling you to install Paramiko for full credential capture.

### HTTP

- Serves fake Apache-style responses
- Captures request method, path, user agent, Basic Auth credentials, and a small POST body sample
- Returns a `401 Unauthorized` challenge for common login paths such as `/admin`, `/wp-login.php`, and `/login`

### FTP

- Sends a ProFTPD-like banner
- Captures `USER` and `PASS` commands
- Always rejects login attempts

---

## Data Pipeline

```text
Attack attempt
      |
      v
honeypot.py
      |
      v
logs/events.jsonl
      |
      v
analyzer.py
      |
      +--> ip-api.com geolocation
      |
      v
logs/analysis.json
      |
      v
dashboard.html
```

---

## Event Schema

Password-based SSH event:

```json
{
  "id": "a3f8bc12",
  "timestamp": "2026-04-28T15:22:41+00:00",
  "protocol": "SSH",
  "src_ip": "185.220.101.47",
  "src_port": 54231,
  "username": "root",
  "password": "123456",
  "auth_method": "password"
}
```

Public-key SSH event:

```json
{
  "id": "b8c91e33a21f",
  "timestamp": "2026-04-28T15:24:12+00:00",
  "protocol": "SSH",
  "src_ip": "203.0.113.10",
  "src_port": 49152,
  "username": "ubuntu",
  "password": null,
  "auth_method": "publickey",
  "key_type": "ssh-rsa",
  "key_fingerprint": "..."
}
```

After analysis, events may also include a `geo` object used by the dashboard.

---

## Dashboard

| Widget | Description |
| --- | --- |
| Global Attack Map | World map with attacker IP locations. |
| Live Event Feed | Recent events with protocol and captured credentials when available. |
| Attack Timeline | Last 24 hours of activity. |
| Protocol Breakdown | SSH vs HTTP vs FTP distribution. |
| Hourly Distribution | Activity grouped by hour. |
| Top Attacker IPs | Most frequent source IPs. |
| Top Countries | Geographic source summary. |
| Credential Tables | Most common usernames, passwords, and username/password pairs. |

---

## Security Considerations

- Deploy only on infrastructure you own or control.
- Prefer a dedicated VM/VPS instead of your personal machine.
- Restrict dashboard access on port `3000` with firewall rules or a private network.
- The honeypot rejects authentication and does not execute attacker commands.
- Captured credentials and source IPs can be sensitive; protect the `logs/` directory.
- Geolocation uses the free `ip-api.com` API, which has rate limits and does not require an API key.

---

## Project Structure

```text
honeyshield/
|-- honeypot.py          # Core honeypot: SSH + HTTP + FTP
|-- analyzer.py          # Event enrichment and statistics
|-- dashboard.html       # Real-time web dashboard
|-- docker-compose.yml   # Container orchestration
|-- Dockerfile           # Python service image
|-- nginx.conf           # Dashboard web server config, if present
|-- docs/
|   `-- dashboard-preview.png
|-- logs/                # Created at runtime
|   |-- events.jsonl
|   |-- analysis.json
|   |-- geo_cache.json
|   `-- ssh_host_key
`-- README.md
```

---

## Roadmap

- [ ] Add `requirements.txt` for Python dependencies
- [ ] Install Paramiko in the Docker image
- [ ] Telegram/Discord alert bot for high-severity events
- [ ] Automatic IP reputation lookup through AbuseIPDB or VirusTotal
- [ ] Export reports as PDF
- [ ] MySQL honeypot module
- [ ] GeoIP database fallback for offline enrichment

---

## License

MIT - see [LICENSE](LICENSE).

---

## Disclaimer

This project is intended for educational and research purposes only. Deploy responsibly on infrastructure you own or control. Do not use it to collect data from systems or networks you do not have permission to monitor.
