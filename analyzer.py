#!/usr/bin/env python3
"""
HoneyShield Analyzer
Reads events.json, enriches with geolocation, detects attack patterns,
and outputs analysis.json consumed by the dashboard.
"""

import json
import time
import os
import sys
import urllib.request
import urllib.error
from pathlib import Path
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta

EVENTS_FILE = Path("logs/events.jsonl")
ANALYSIS_FILE = Path("logs/analysis.json")
CACHE_FILE = Path("logs/geo_cache.json")

# ── Geo Cache ─────────────────────────────────────────────────────────────────
def load_cache() -> dict:
    if CACHE_FILE.exists():
        with open(CACHE_FILE) as f:
            return json.load(f)
    return {}


def save_cache(cache: dict):
    with open(CACHE_FILE, "w") as f:
        json.dump(cache, f)


def geolocate_ip(ip: str, cache: dict) -> dict:
    """Free IP geolocation via ip-api.com (no key needed, 45 req/min)."""
    if ip in cache:
        return cache[ip]
    # Skip private/loopback
    if ip.startswith(("10.", "192.168.", "172.", "127.", "::1")):
        return {"country": "Private", "countryCode": "XX", "city": "Local", "lat": 0, "lon": 0, "isp": "Local"}
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,lat,lon,isp,org,as"
        with urllib.request.urlopen(url, timeout=5) as r:
            data = json.loads(r.read())
        if data.get("status") == "success":
            result = {
                "country": data.get("country", "Unknown"),
                "countryCode": data.get("countryCode", "??"),
                "city": data.get("city", "Unknown"),
                "lat": data.get("lat", 0),
                "lon": data.get("lon", 0),
                "isp": data.get("isp", "Unknown"),
                "org": data.get("org", ""),
                "asn": data.get("as", ""),
            }
            cache[ip] = result
            time.sleep(0.1)  # Rate limit respect
            return result
    except Exception:
        pass
    return {"country": "Unknown", "countryCode": "??", "city": "Unknown", "lat": 0, "lon": 0, "isp": "Unknown"}


# ── Event Loading ─────────────────────────────────────────────────────────────
def load_events() -> list:
    if not EVENTS_FILE.exists():
        return []
    events = []
    with open(EVENTS_FILE) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return events


# ── Analysis ──────────────────────────────────────────────────────────────────
def analyze(events: list, geo_cache: dict) -> dict:
    if not events:
        return _empty_analysis()

    # Enrich with geo
    for ev in events:
        ip = ev.get("src_ip", "")
        if ip and "geo" not in ev:
            ev["geo"] = geolocate_ip(ip, geo_cache)

    # Counters
    protocol_counts = Counter(ev.get("protocol") for ev in events)
    ip_counts = Counter(ev.get("src_ip") for ev in events)
    country_counts = Counter(ev.get("geo", {}).get("country", "Unknown") for ev in events)
    hour_counts = Counter()
    cred_pairs = Counter()
    usernames = Counter()
    passwords = Counter()
    paths = Counter()

    for ev in events:
        ts = ev.get("timestamp", "")
        if ts:
            try:
                dt = datetime.fromisoformat(ts)
                hour_counts[dt.hour] += 1
            except Exception:
                pass
        u = ev.get("username")
        p = ev.get("password")
        if u:
            usernames[u] += 1
        if p:
            passwords[p] += 1
        if u and p:
            cred_pairs[f"{u}:{p}"] += 1
        path = ev.get("path")
        if path:
            paths[path] += 1

    # Timeline (last 24h by hour)
    now = datetime.now(timezone.utc)
    timeline = []
    for h in range(24):
        slot = (now - timedelta(hours=23 - h)).replace(minute=0, second=0, microsecond=0)
        label = slot.strftime("%H:%M")
        count = sum(
            1 for ev in events
            if ev.get("timestamp", "")
            and abs((datetime.fromisoformat(ev["timestamp"]) - slot).total_seconds()) < 3600
        )
        timeline.append({"time": label, "count": count})

    # Attack map points
    map_points = []
    seen = set()
    for ev in events:
        ip = ev.get("src_ip", "")
        if ip and ip not in seen:
            geo = ev.get("geo", {})
            if geo.get("lat") and geo.get("lon"):
                map_points.append({
                    "ip": ip,
                    "lat": geo["lat"],
                    "lon": geo["lon"],
                    "country": geo.get("country", "?"),
                    "city": geo.get("city", "?"),
                    "count": ip_counts[ip],
                    "protocol": ev.get("protocol", "?"),
                })
                seen.add(ip)

    # Recent events (last 50)
    recent = sorted(events, key=lambda e: e.get("timestamp", ""), reverse=True)[:50]

    return {
        "generated_at": now.isoformat(),
        "total_attacks": len(events),
        "unique_ips": len(ip_counts),
        "countries_count": len(country_counts),
        "protocol_breakdown": dict(protocol_counts.most_common()),
        "top_ips": [{"ip": ip, "count": c} for ip, c in ip_counts.most_common(10)],
        "top_countries": [{"country": c, "count": n} for c, n in country_counts.most_common(10)],
        "top_usernames": [{"value": u, "count": c} for u, c in usernames.most_common(10)],
        "top_passwords": [{"value": p, "count": c} for p, c in passwords.most_common(10)],
        "top_creds": [{"pair": pair, "count": c} for pair, c in cred_pairs.most_common(10)],
        "top_paths": [{"path": p, "count": c} for p, c in paths.most_common(10)],
        "hourly_distribution": [{"hour": h, "count": hour_counts.get(h, 0)} for h in range(24)],
        "timeline_24h": timeline,
        "map_points": map_points,
        "recent_events": recent,
    }


def _empty_analysis() -> dict:
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_attacks": 0,
        "unique_ips": 0,
        "countries_count": 0,
        "protocol_breakdown": {},
        "top_ips": [],
        "top_countries": [],
        "top_usernames": [],
        "top_passwords": [],
        "top_creds": [],
        "top_paths": [],
        "hourly_distribution": [{"hour": h, "count": 0} for h in range(24)],
        "timeline_24h": [],
        "map_points": [],
        "recent_events": [],
    }


# ── Demo Data Generator ──────────────────────────────────────────────────────
def generate_demo_events(n: int = 200):
    """Generate realistic fake events for demo/testing purposes."""
    import random
    import hashlib

    ips_countries = [
        ("45.33.32.156", "United States", "New York", 40.71, -74.00, "Linode"),
        ("185.220.101.47", "Germany", "Frankfurt", 50.11, 8.68, "Tor Exit Node"),
        ("103.21.244.0", "China", "Beijing", 39.90, 116.40, "Alibaba Cloud"),
        ("195.54.161.115", "Russia", "Moscow", 55.75, 37.62, "RuNet"),
        ("193.32.162.15", "Netherlands", "Amsterdam", 52.37, 4.89, "DigitalOcean"),
        ("196.216.2.16", "South Africa", "Johannesburg", -26.20, 28.04, "TENET"),
        ("202.29.228.150", "Thailand", "Bangkok", 13.75, 100.52, "CAT Telecom"),
        ("5.188.206.206", "Russia", "Saint Petersburg", 59.93, 30.32, "Selectel"),
        ("89.248.167.131", "Netherlands", "Amsterdam", 52.37, 4.89, "Censys"),
        ("61.177.172.167", "China", "Shanghai", 31.22, 121.46, "ChinaNet"),
    ]

    common_creds = [
        ("root", "root"), ("admin", "admin"), ("root", "123456"),
        ("admin", "password"), ("pi", "raspberry"), ("ubuntu", "ubuntu"),
        ("user", "user"), ("root", "toor"), ("admin", "1234"),
        ("test", "test"), ("root", "pass"), ("oracle", "oracle"),
    ]

    http_paths = [
        "/admin", "/wp-login.php", "/.env", "/phpMyAdmin/",
        "/api/v1/users", "/.git/config", "/config.php",
        "/shell.php", "/backup.zip", "/login",
    ]

    protocols = ["SSH", "SSH", "SSH", "HTTP", "FTP"]  # SSH is most common

    events = []
    base_time = datetime.now(timezone.utc) - timedelta(hours=24)

    for i in range(n):
        ip_data = random.choice(ips_countries)
        ip, country, city, lat, lon, isp = ip_data
        # Randomize IP slightly
        parts = ip.split(".")
        parts[-1] = str(random.randint(1, 254))
        src_ip = ".".join(parts)

        proto = random.choice(protocols)
        cred = random.choice(common_creds)
        ts = (base_time + timedelta(seconds=random.randint(0, 86400))).isoformat()

        ev = {
            "id": hashlib.sha1(f"{i}{src_ip}".encode()).hexdigest()[:12],
            "timestamp": ts,
            "protocol": proto,
            "src_ip": src_ip,
            "src_port": random.randint(30000, 65000),
            "username": cred[0],
            "password": cred[1],
            "geo": {
                "country": country,
                "countryCode": country[:2].upper(),
                "city": city,
                "lat": lat + random.uniform(-0.5, 0.5),
                "lon": lon + random.uniform(-0.5, 0.5),
                "isp": isp,
            },
        }
        if proto == "HTTP":
            ev["path"] = random.choice(http_paths)
            ev["method"] = random.choice(["GET", "POST"])
        events.append(ev)

    # Write to JSONL
    EVENTS_FILE.parent.mkdir(exist_ok=True)
    with open(EVENTS_FILE, "w") as f:
        for ev in events:
            f.write(json.dumps(ev) + "\n")
    print(f"✅ Generated {n} demo events → {EVENTS_FILE}")


# ── Main ──────────────────────────────────────────────────────────────────────
def run_once():
    print("🔍 Loading events...")
    events = load_events()
    print(f"   Found {len(events)} events")
    cache = load_cache()
    print("🌍 Enriching with geolocation...")
    result = analyze(events, cache)
    save_cache(cache)
    ANALYSIS_FILE.parent.mkdir(exist_ok=True)
    with open(ANALYSIS_FILE, "w") as f:
        json.dump(result, f, indent=2)
    print(f"✅ Analysis saved → {ANALYSIS_FILE}")
    print(f"   Total attacks : {result['total_attacks']}")
    print(f"   Unique IPs    : {result['unique_ips']}")
    print(f"   Countries     : {result['countries_count']}")


def run_watch(interval: int = 60):
    """Continuously re-analyze every `interval` seconds."""
    print(f"👁  Watch mode — refreshing every {interval}s (Ctrl+C to stop)")
    while True:
        run_once()
        time.sleep(interval)


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "once"
    if cmd == "demo":
        n = int(sys.argv[2]) if len(sys.argv) > 2 else 200
        generate_demo_events(n)
        run_once()
    elif cmd == "watch":
        run_watch(int(sys.argv[2]) if len(sys.argv) > 2 else 60)
    else:
        run_once()
