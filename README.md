# 🍯 HoneyShield — Multi-Protocol Honeypot & Threat Intelligence Platform

![Python](https://img.shields.io/badge/Python-3.11+-blue?style=flat-square&logo=python)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square&logo=docker)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square)

> A production-ready honeypot system that simulates SSH, HTTP, and FTP services to capture real-world attack attempts, enrich them with geolocation intelligence, and visualize attacker behavior in a real-time dashboard.

---

## 📸 Dashboard Preview

![Dashboard Screenshot](docs/dashboard-preview.png)

> *Dashboard showing live attack map, credential brute-force attempts, and attack timeline.*

---

## 🏗 Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                         HoneyShield                             │
│                                                                 │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────────┐  │
│  │   Honeypot   │    │   Analyzer   │    │    Dashboard     │  │
│  │              │    │              │    │                  │  │
│  │  SSH :22     │───▶│  Geo-enrich  │───▶│  Leaflet map     │  │
│  │  HTTP :80    │    │  Pattern     │    │  Chart.js graphs │  │
│  │  FTP :21     │    │  detection   │    │  Live feed       │  │
│  │              │    │  Stats gen   │    │                  │  │
│  └──────────────┘    └──────────────┘    └──────────────────┘  │
│         │                   │                      │            │
│         ▼                   ▼                      ▼            │
│    logs/events.jsonl   logs/analysis.json    nginx :3000        │
└─────────────────────────────────────────────────────────────────┘
```

### Components

| Component | Description |
|-----------|-------------|
| `honeypot.py` | Multi-threaded fake SSH/HTTP/FTP servers that log all connection attempts |
| `analyzer.py` | Reads events, calls IP geolocation API, computes statistics, outputs JSON |
| `dashboard.html` | Single-file real-time dashboard using Leaflet.js + Chart.js |
| `docker-compose.yml` | Full containerized deployment |

---

## 🛠 Tech Stack

- Python
- Docker
- HTML/CSS/JavaScript
- Chart.js
- Leaflet.js
- Linux
- JSON APIs
- Multithreading
- Socket Programming

## 🚀 Quick Start

### Option A — Docker (recommended)

```bash
git clone https://github.com/estebanlautaro/HoneyShield.git
cd HoneyShield

# Start all services
docker compose up -d

# Watch logs
docker compose logs -f

# Open dashboard
open http://localhost:3000
```

> ⚠️ **Deploy only on a dedicated VM/VPS**, never on your personal machine.  
> Cloud providers like DigitalOcean, Linode, or AWS EC2 (free tier) work great.

### Option B — Run locally (dev/testing)

```bash
# Generate demo data and analyze it
python analyzer.py demo 500

# Open dashboard directly in browser
open dashboard.html
```

---

## ⚙️ Configuration

Edit the port bindings in `docker-compose.yml`:

```yaml
ports:
  - "2222:22"   # SSH  (change left side to expose differently)
  - "8080:80"   # HTTP
  - "2121:21"   # FTP
```

Run the analyzer in watch mode to refresh every N seconds:

```bash
python analyzer.py watch 30
```

---

## 📊 What the Dashboard Shows

| Widget | Description |
|--------|-------------|
| **Global Attack Map** | World map with attacker IP locations, colored by protocol |
| **Live Event Feed** | Real-time stream of incoming attacks with credentials |
| **Attack Timeline** | 24-hour bar/line chart of attack frequency |
| **Protocol Breakdown** | Donut chart — SSH vs HTTP vs FTP distribution |
| **Hourly Heatmap** | Which hours attackers are most active |
| **Top Attacker IPs** | Most aggressive source IPs |
| **Top Countries** | Geographic origin of attacks |
| **Credential Wordlists** | Most frequently tried usernames & passwords |

---

## 🔬 Technical Details

### Honeypot Behavior

- **SSH**: Sends a realistic `OpenSSH_8.9p1` banner, captures client banners and credential attempts
- **HTTP**: Serves fake Apache responses, captures `Authorization: Basic` headers and POST body credentials, mimics popular attack targets (`/wp-login.php`, `/.env`, `/phpMyAdmin/`)
- **FTP**: Full `USER`/`PASS` exchange with realistic ProFTPD banner, always rejects credentials

### Data Pipeline

```
Attack attempt
     │
     ▼
honeypot.py  ──▶  logs/events.jsonl  (append-only JSONL)
                        │
                        ▼
              analyzer.py  ──▶  ip-api.com (geolocation)
                                      │
                                      ▼
                              logs/analysis.json  ──▶  dashboard.html
```

### Event Schema

```json
{
  "id": "a3f8bc12",
  "timestamp": "2024-01-15T03:22:41+00:00",
  "protocol": "SSH",
  "src_ip": "185.220.101.47",
  "src_port": 54231,
  "username": "root",
  "password": "123456",
  "geo": {
    "country": "Germany",
    "city": "Frankfurt",
    "lat": 50.11,
    "lon": 8.68,
    "isp": "Tor Exit Node"
  }
}
```

---

## 🛡 Security Considerations

- **Never deploy on your personal machine** — this service intentionally exposes ports to the internet
- Use a dedicated cloud VM with firewall rules limiting dashboard access (port 3000) to your IP
- The honeypot does **not** execute any attacker payloads — it only reads input
- All fake services immediately close connections after logging
- Geolocation uses the free `ip-api.com` API (no key required, 45 req/min)

---

## 📁 Project Structure

```
honeyshield/
├── honeypot.py          # Core honeypot (SSH + HTTP + FTP)
├── analyzer.py          # Event enrichment & statistics
├── dashboard.html       # Real-time web dashboard
├── docker-compose.yml   # Container orchestration
├── Dockerfile           # Python service image
├── nginx.conf           # Dashboard web server config
├── logs/                # Auto-created at runtime
│   ├── events.jsonl     # Raw attack events (append-only)
│   ├── analysis.json    # Processed stats for dashboard
│   └── geo_cache.json   # IP geolocation cache
└── README.md
```

---

## 🗺 Roadmap

- [ ] Telegram/Discord alert bot for high-severity events
- [ ] Automatic IP reputation lookup (AbuseIPDB, VirusTotal)
- [ ] Export reports as PDF
- [ ] MySQL honeypot module
- [ ] Machine learning anomaly detection on credential patterns
- [ ] GeoIP database fallback (no internet required)

---

## 📄 License

MIT — see [LICENSE](LICENSE)

---

## ⚠️ Disclaimer

This project is intended for **educational and research purposes only**. Deploy responsibly on infrastructure you own or control. Do not use to collect data on systems you do not have permission to monitor.
