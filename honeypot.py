#!/usr/bin/env python3
"""
HoneyShield - Multi-Protocol Honeypot
Simulates SSH, HTTP, and FTP services to capture and log attack attempts.
"""

import socket
import threading
import logging
import json
import time
import os
import hashlib
from datetime import datetime, timezone
from pathlib import Path

# ── Logging ──────────────────────────────────────────────────────────────────
LOG_DIR = Path("logs")
LOG_DIR.mkdir(exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_DIR / "honeypot.log"),
        logging.StreamHandler(),
    ],
)
log = logging.getLogger("honeypot")

EVENTS_FILE = LOG_DIR / "events.jsonl"


def save_event(event: dict):
    """Append a single event to the JSONL events file."""
    with open(EVENTS_FILE, "a") as f:
        f.write(json.dumps(event) + "\n")
    log.info(
        f"[{event['protocol']}] {event['src_ip']}:{event['src_port']} → "
        f"user={event.get('username','?')} pass={event.get('password','?')}"
    )


def build_event(protocol: str, src_ip: str, src_port: int, **kwargs) -> dict:
    return {
        "id": hashlib.sha1(f"{time.time()}{src_ip}{src_port}".encode()).hexdigest()[:12],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "protocol": protocol,
        "src_ip": src_ip,
        "src_port": src_port,
        **kwargs,
    }


# ── SSH Honeypot ──────────────────────────────────────────────────────────────
SSH_BANNER = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"


def handle_ssh_client(conn: socket.socket, addr: tuple):
    src_ip, src_port = addr
    try:
        conn.settimeout(10)
        conn.sendall(SSH_BANNER)
        raw = conn.recv(256)
        # Parse a minimal SSH client banner / key exchange init
        username, password = "unknown", "unknown"
        if raw:
            text = raw.decode(errors="replace")
            # Very naive credential extraction from raw bytes (real SSH needs paramiko)
            parts = text.split("\x00")
            for i, p in enumerate(parts):
                if p.lower() in ("root", "admin", "ubuntu", "user", "pi"):
                    username = p
                if len(p) >= 4 and p.isascii() and p not in username:
                    password = p
        event = build_event("SSH", src_ip, src_port, username=username, password=password, raw_sample=raw[:64].hex())
        save_event(event)
    except Exception:
        pass
    finally:
        conn.close()


# ── HTTP Honeypot ─────────────────────────────────────────────────────────────
HTTP_RESPONSE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Server: Apache/2.4.54 (Ubuntu)\r\n"
    b"Content-Type: text/html\r\n"
    b"Connection: close\r\n\r\n"
    b"<html><body><h1>It works!</h1></body></html>"
)

LOGIN_RESPONSE = (
    b"HTTP/1.1 401 Unauthorized\r\n"
    b"WWW-Authenticate: Basic realm=\"Admin Panel\"\r\n"
    b"Content-Length: 0\r\n"
    b"Connection: close\r\n\r\n"
)


def parse_http_request(raw: bytes) -> dict:
    info = {"method": "?", "path": "/", "user_agent": "?", "username": None, "password": None, "body": ""}
    try:
        lines = raw.decode(errors="replace").split("\r\n")
        if lines:
            parts = lines[0].split(" ")
            info["method"] = parts[0] if len(parts) > 0 else "?"
            info["path"] = parts[1] if len(parts) > 1 else "/"
        for line in lines[1:]:
            if line.lower().startswith("user-agent:"):
                info["user_agent"] = line.split(":", 1)[1].strip()
            if line.lower().startswith("authorization: basic "):
                import base64
                encoded = line.split(" ", 2)[2].strip()
                decoded = base64.b64decode(encoded + "==").decode(errors="replace")
                if ":" in decoded:
                    info["username"], info["password"] = decoded.split(":", 1)
        # Body (POST credentials)
        if b"\r\n\r\n" in raw:
            info["body"] = raw.split(b"\r\n\r\n", 1)[1].decode(errors="replace")[:200]
    except Exception:
        pass
    return info


def handle_http_client(conn: socket.socket, addr: tuple):
    src_ip, src_port = addr
    try:
        conn.settimeout(10)
        raw = conn.recv(4096)
        if not raw:
            return
        info = parse_http_request(raw)
        event = build_event(
            "HTTP", src_ip, src_port,
            method=info["method"],
            path=info["path"],
            user_agent=info["user_agent"],
            username=info.get("username"),
            password=info.get("password"),
            body_sample=info["body"][:100],
        )
        save_event(event)
        if info["path"] in ("/admin", "/admin/", "/wp-login.php", "/login"):
            conn.sendall(LOGIN_RESPONSE)
        else:
            conn.sendall(HTTP_RESPONSE)
    except Exception:
        pass
    finally:
        conn.close()


# ── FTP Honeypot ──────────────────────────────────────────────────────────────
FTP_BANNER = b"220 ProFTPD 1.3.7c Server (Debian) [::ffff:192.168.1.1]\r\n"
FTP_USER_OK = b"331 Password required for {user}\r\n"
FTP_PASS_FAIL = b"530 Login incorrect.\r\n"
FTP_QUIT = b"221 Goodbye.\r\n"


def handle_ftp_client(conn: socket.socket, addr: tuple):
    src_ip, src_port = addr
    username, password = "unknown", "unknown"
    try:
        conn.settimeout(15)
        conn.sendall(FTP_BANNER)
        for _ in range(6):
            line = conn.recv(256).decode(errors="replace").strip()
            if not line:
                break
            if line.upper().startswith("USER "):
                username = line[5:].strip()
                conn.sendall(FTP_USER_OK.replace(b"{user}", username.encode()))
            elif line.upper().startswith("PASS "):
                password = line[5:].strip()
                event = build_event("FTP", src_ip, src_port, username=username, password=password)
                save_event(event)
                conn.sendall(FTP_PASS_FAIL)
            elif line.upper().startswith("QUIT"):
                conn.sendall(FTP_QUIT)
                break
    except Exception:
        pass
    finally:
        conn.close()


# ── Generic TCP Server ────────────────────────────────────────────────────────
def start_tcp_server(port: int, handler, name: str):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind(("0.0.0.0", port))
    except PermissionError:
        log.warning(f"[{name}] Cannot bind to port {port} — try running as root or use ports >1024")
        # Use high port fallback for development
        fallback = port + 10000
        srv.bind(("0.0.0.0", fallback))
        log.info(f"[{name}] Bound to fallback port {fallback}")
    srv.listen(50)
    log.info(f"[{name}] Listening on {srv.getsockname()}")
    while True:
        try:
            conn, addr = srv.accept()
            t = threading.Thread(target=handler, args=(conn, addr), daemon=True)
            t.start()
        except Exception as e:
            log.error(f"[{name}] Accept error: {e}")


# ── Entry Point ───────────────────────────────────────────────────────────────
SERVICES = [
    (22,  handle_ssh_client,  "SSH"),
    (80,  handle_http_client, "HTTP"),
    (21,  handle_ftp_client,  "FTP"),
]

if __name__ == "__main__":
    log.info("🍯  HoneyShield starting — press Ctrl+C to stop")
    threads = []
    for port, handler, name in SERVICES:
        t = threading.Thread(target=start_tcp_server, args=(port, handler, name), daemon=True)
        t.start()
        threads.append(t)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        log.info("Shutting down HoneyShield.")
