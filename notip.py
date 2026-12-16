#!/usr/bin/env python3
"""Daemon pemantau SSH masuk dan SSH keluar.

Berjalan di Ubuntu 22.04 (OpenSSH 8.9, Python 3.10), 24.04 (OpenSSH 9.6),
dan 26.04 (OpenSSH 10). Log lama memakai tag sshd; OpenSSH 9.8 ke atas
memakai sshd-auth dan sshd-session. Keduanya dikenali.

SSH masuk dibaca dari /var/log/auth.log, atau dari journal systemd bila
berkas itu tidak ada. SSH keluar dideteksi dari proses ssh, scp, dan sftp
beserta soket TCP-nya, pada port tujuan mana pun.

Alert dikirim ke server Notip lewat POST /api/v1/messages
dengan Authorization: Bearer <token>. Token diambil dari
environment NOTIP_PUBLISH_TOKEN dari file .env (biasanya
/etc/notip/.env via systemd), atau sementara dari
notip.publish_token di config.json.

Program terpasang di /usr/sbin/notip.
Config: /etc/notip/config.json
Env:    /etc/notip/.env  (NOTIP_PUBLISH_TOKEN, mode 0600)
Log:    /var/log/notip/notip.log

Jalankan sebagai root:
    sudo bash /home/dedy/notip/install.sh
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import pwd
import queue
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).resolve().parent
CONFIG_DIR = Path("/etc/notip")
STATE_DIR = Path("/var/lib/notip")
LOG_DIR = Path("/var/log/notip")
HOST = socket.gethostname()

CLIENTS = {"ssh", "scp", "sftp"}
# ESTABLISHED, SYN_SENT, SYN_RECV, FIN_WAIT1, FIN_WAIT2, CLOSE_WAIT, LAST_ACK, CLOSING
ACTIVE_STATES = {0x01, 0x02, 0x03, 0x04, 0x05, 0x08, 0x09, 0x0B}
LISTEN_STATE = 0x0A

DEFAULT_CONFIG: dict = {
    "log_file": str(LOG_DIR / "notip.log"),
    "poll_seconds": 1,
    "failed_window_seconds": 600,
    "max_log_bytes": 10 * 1024 * 1024,
    "log_backups": 5,
    "auth_log": "/var/log/auth.log",
    "notip": {
        "enabled": True,
        "server": "https://www.notip.web.id",
        "retries": 3,
        "topic": "",
        "publish_token": "",
    },
}

NOTIP_DEFAULT_SERVER = "https://www.notip.web.id"
MAX_NOTIP_TITLE = 200
MAX_NOTIP_BODY = 4096
MAX_NOTIP_TAGS = 8
RE_NOTIP_TOPIC = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
RE_NOTIP_TAG = re.compile(r"^[A-Za-z0-9_-]{1,32}$")

# OpenSSH 10 memecah daemon menjadi sshd, sshd-auth, dan sshd-session.
RE_SSHD_LINE = re.compile(
    r"\b(?:sshd-session|sshd-auth|sshd)(?:\[\d+\])?:\s+(.*)$"
)
RE_ACCEPTED = re.compile(r"^Accepted (\S+) for (\S+) from (\S+) port (\d+)\b")
RE_FAILED = re.compile(
    r"^Failed (password|publickey) for (invalid user )?(\S+) from (\S+) port (\d+)\b"
)
RE_CLOSED = re.compile(r"^Disconnected from user (\S+) (\S+) port (\d+)\b")

_log_lock = threading.Lock()
_once_lock = threading.Lock()
_once_keys: set[str] = set()
_config: dict = {}


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _read_dotenv_token(paths: list[Path]) -> str:
    """Read NOTIP_PUBLISH_TOKEN from a simple KEY=VALUE .env file."""
    for path in paths:
        if not path.is_file():
            continue
        try:
            for raw in path.read_text(encoding="utf-8").splitlines():
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("export "):
                    line = line[7:].strip()
                if not line.startswith("NOTIP_PUBLISH_TOKEN="):
                    continue
                value = line.split("=", 1)[1].strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
                    value = value[1:-1]
                return value.strip()
        except OSError:
            continue
    return ""


def load_config(path: Path) -> dict:
    data: dict = {}
    if path.is_file():
        data = json.loads(path.read_text(encoding="utf-8"))
    cfg = dict(DEFAULT_CONFIG)
    notip = dict(DEFAULT_CONFIG["notip"])
    if isinstance(data.get("notip"), dict):
        notip.update(data["notip"])
    elif isinstance(data.get("ntfy"), dict):
        # Config lama masih memakai blok ntfy. Ambil saklar dan jumlah ulanginya,
        # tetapi arahkan pengiriman ke server Notip.
        legacy = data["ntfy"]
        if "enabled" in legacy:
            notip["enabled"] = legacy["enabled"]
        if "retries" in legacy:
            notip["retries"] = legacy["retries"]
        if legacy.get("topic"):
            notip["topic"] = legacy["topic"]
    for key, value in data.items():
        if key not in {"ntfy", "notip"}:
            cfg[key] = value
    notip["server"] = _notip_server(notip.get("server"))
    notip["retries"] = max(1, int(notip.get("retries") or 3))
    notip["topic"] = str(notip.get("topic") or "").strip()
    token = str(notip.get("publish_token") or "").strip()
    if not token:
        token = str(os.environ.get("NOTIP_PUBLISH_TOKEN") or "").strip()
    if not token:
        token = _read_dotenv_token(
            [
                CONFIG_DIR / ".env",
                path.resolve().parent / ".env",
                BASE / ".env",
            ]
        )
    notip["publish_token"] = token
    cfg["notip"] = notip
    cfg["log_file"] = str(_abs(cfg["log_file"]))
    cfg["poll_seconds"] = max(0.2, float(cfg["poll_seconds"]))
    cfg["failed_window_seconds"] = max(1, float(cfg["failed_window_seconds"]))
    return cfg


def _notip_server(value: object) -> str:
    server = str(value or "").strip().rstrip("/")
    lowered = server.lower()
    if not server or "ntfy.sh" in lowered:
        return NOTIP_DEFAULT_SERVER
    if not (lowered.startswith("https://") or lowered.startswith("http://")):
        return NOTIP_DEFAULT_SERVER
    return server


def _abs(value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        path = CONFIG_DIR / path
    return path


def _give_to_project_owner(handle) -> None:
    """Log dan state hanya root yang boleh baca. Isinya memuat akun dan perintah SSH."""
    if os.geteuid() != 0:
        return
    try:
        os.fchown(handle.fileno(), 0, 0)
        os.fchmod(handle.fileno(), 0o640)
    except OSError:
        pass


def write_event(event: dict) -> dict:
    event = dict(event)
    event.setdefault("ts", now_iso())
    event.setdefault("host", HOST)
    line = json.dumps(event, ensure_ascii=False)
    path = Path(_config["log_file"]) if _config else LOG_DIR / "notip.log"
    with _log_lock:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            _rotate(path)
            with path.open("a", encoding="utf-8") as handle:
                _give_to_project_owner(handle)
                handle.write(line + "\n")
        except PermissionError:
            print(f"notip: tidak bisa menulis {path}", file=sys.stderr)
    print(line, flush=True)
    return event


def _rotate(path: Path) -> None:
    if not _config:
        return
    try:
        if path.stat().st_size < int(_config["max_log_bytes"]):
            return
    except FileNotFoundError:
        return
    backups = int(_config["log_backups"])
    for index in range(backups, 1, -1):
        src = path.with_name(f"{path.name}.{index - 1}")
        dst = path.with_name(f"{path.name}.{index}")
        if src.exists():
            src.replace(dst)
    path.replace(path.with_name(f"{path.name}.1"))


def log_once(key: str, message: str) -> None:
    with _once_lock:
        if key in _once_keys:
            return
        _once_keys.add(key)
    write_event({"dir": "sys", "event": "error", "message": message})


def parse_proc_addr(addr: str) -> tuple[str, int]:
    ip_hex, port_hex = addr.split(":")
    port = int(port_hex, 16)
    if len(ip_hex) == 8:
        ip = socket.inet_ntoa(struct.pack("<L", int(ip_hex, 16)))
    elif len(ip_hex) == 32:
        raw = b"".join(
            struct.pack("<L", int(ip_hex[index : index + 8], 16))
            for index in range(0, 32, 8)
        )
        ip = socket.inet_ntop(socket.AF_INET6, raw)
    else:
        raise ValueError(addr)
    return ip, port


def load_tcp_inodes() -> dict[int, dict]:
    found: dict[int, dict] = {}
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines[1:]:
            parts = line.split()
            if len(parts) < 10:
                continue
            try:
                local_ip, local_port = parse_proc_addr(parts[1])
                remote_ip, remote_port = parse_proc_addr(parts[2])
                state = int(parts[3], 16)
                inode = int(parts[9])
            except (ValueError, IndexError):
                continue
            if inode <= 0:
                continue
            found[inode] = {
                "inode": inode,
                "local_ip": local_ip,
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "state": state,
            }
    return found


def _comm(pid: int) -> str:
    return Path(f"/proc/{pid}/comm").read_text(encoding="utf-8").strip()


def _cmdline(pid: int) -> str:
    raw = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\x00", b" ")
    text = raw.decode("utf-8", "replace").strip()
    if not text:
        text = _comm(pid)
    return text[:500]


def _user(pid: int) -> str:
    uid = None
    for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("Uid:"):
            uid = int(line.split()[1])
            break
    if uid is None:
        return "?"
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def _socket_inodes(pid: int) -> list[int]:
    inodes: list[int] = []
    fd_dir = Path(f"/proc/{pid}/fd")
    for entry in fd_dir.iterdir():
        try:
            target = os.readlink(entry)
        except OSError:
            continue
        if target.startswith("socket:[") and target.endswith("]"):
            try:
                inodes.append(int(target[8:-1]))
            except ValueError:
                continue
    return inodes


def scan_outbound() -> dict[int, dict]:
    table = load_tcp_inodes()
    found: dict[int, dict] = {}
    proc = Path("/proc")
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            comm = _comm(pid)
        except OSError:
            continue
        if comm not in CLIENTS:
            continue
        try:
            inodes = _socket_inodes(pid)
            user = _user(pid)
            cmd = _cmdline(pid)
        except OSError:
            continue
        listen_ports: set[int] = set()
        sockets: list[dict] = []
        for inode in inodes:
            info = table.get(inode)
            if not info:
                continue
            if info["state"] == LISTEN_STATE:
                listen_ports.add(info["local_port"])
            else:
                sockets.append(info)
        for info in sockets:
            if info["state"] not in ACTIVE_STATES:
                continue
            if info["local_port"] in listen_ports:
                continue
            if info["remote_port"] == 0 or info["remote_ip"] in {"0.0.0.0", "::"}:
                continue
            found[info["inode"]] = {
                "dir": "out",
                "user": user,
                "to": info["remote_ip"],
                "port": info["remote_port"],
                "pid": pid,
                "cmd": cmd,
                "proc": comm,
            }
    return found


def message_from_auth_line(line: str) -> str | None:
    match = RE_SSHD_LINE.search(line)
    if not match:
        return None
    return match.group(1).strip()


def parse_sshd_message(message: str) -> dict | None:
    accepted = RE_ACCEPTED.match(message)
    if accepted:
        return {
            "dir": "in",
            "event": "accepted",
            "method": accepted.group(1),
            "user": accepted.group(2),
            "from": accepted.group(3),
            "port": int(accepted.group(4)),
        }
    failed = RE_FAILED.match(message)
    if failed:
        method = failed.group(1)
        return {
            "dir": "in",
            "event": "failed" if method == "password" else "failed_publickey",
            "method": method,
            "invalid_user": failed.group(2) is not None,
            "user": failed.group(3),
            "from": failed.group(4),
            "port": int(failed.group(5)),
        }
    closed = RE_CLOSED.match(message)
    if closed:
        return {
            "dir": "in",
            "event": "closed",
            "user": closed.group(1),
            "from": closed.group(2),
            "port": int(closed.group(3)),
        }
    return None


def parse_any(text: str) -> dict | None:
    text = text.strip()
    if not text:
        return None
    if len(text) > 2000:
        text = text[:2000]
    extracted = message_from_auth_line(text)
    message = extracted if extracted is not None else text
    if extracted is None and not message.startswith(("Accepted ", "Failed ", "Disconnected ")):
        return None
    return parse_sshd_message(message)


def _subject(text: str) -> str:
    return " ".join(text.split())


def notify_accepted(event: dict) -> dict:
    subject = _subject(
        f"[notip {event['host']}] SSH masuk: {event['user']} dari {event['from']}"
    )
    body = (
        "SSH masuk berhasil\n\n"
        f"Server: {event['host']}\n"
        f"Waktu: {event['ts']}\n"
        f"Pengguna: {event['user']}\n"
        f"Dari: {event['from']} port {event['port']}\n"
        f"Metode: {event['method']}\n"
    )
    return {"subject": subject, "body": body, "priority": "high", "tags": "warning"}


def notify_failure(event: dict) -> dict:
    user = event["user"]
    if event.get("invalid_user"):
        user += " (tidak dikenal)"
    subject = _subject(
        f"[notip {event['host']}] SSH gagal: {event['user']} dari {event['from']}"
    )
    body = (
        "Percobaan SSH gagal\n\n"
        f"Server: {event['host']}\n"
        f"Waktu: {event['ts']}\n"
        f"Pengguna: {user}\n"
        f"Dari: {event['from']} port {event['port']}\n"
        f"Metode: {event['method']}\n"
    )
    return {"subject": subject, "body": body, "priority": "urgent", "tags": "warning"}


def notify_outbound(event: dict) -> dict:
    subject = _subject(
        f"[notip {event['host']}] SSH keluar: {event['user']} ke {event['to']}:{event['port']}"
    )
    body = (
        "SSH keluar dari server\n\n"
        f"Server: {event['host']}\n"
        f"Waktu: {event['ts']}\n"
        f"Pengguna lokal: {event['user']}\n"
        f"Tujuan: {event['to']} port {event['port']}\n"
        f"Proses: {event['proc']}\n"
        f"PID: {event['pid']}\n"
        f"Perintah: {event['cmd']}\n"
    )
    return {"subject": subject, "body": body, "priority": "high", "tags": "arrow_right"}


class FailureMailer:
    """Jendela waktu untuk gagal-login dari IP yang sama.

    Gagal password: notifikasi pertama langsung, sisanya digabung.
    Gagal publickey: tidak mengganggu login biasa yang mencoba beberapa kunci.
    Bila dalam jendela tidak ada login berhasil, satu notifikasi ringkasan dikirim.
    """

    def __init__(self, window: float, host: str) -> None:
        self.window = window
        self.host = host
        self._lock = threading.Lock()
        self._password: dict[str, dict] = {}
        self._publickey: dict[str, dict] = {}

    def password_failure(self, event: dict) -> list[dict]:
        with self._lock:
            return self._push(self._password, event, send_immediate=True, kind="password")

    def publickey_failure(self, event: dict) -> list[dict]:
        with self._lock:
            return self._push(self._publickey, event, send_immediate=False, kind="publickey")

    def accepted(self, ip: str) -> None:
        with self._lock:
            self._publickey.pop(ip, None)

    def flush(self) -> list[dict]:
        now = time.monotonic()
        with self._lock:
            due = []
            due.extend(self._expire(self._password, now, "password"))
            due.extend(self._expire(self._publickey, now, "publickey"))
            return due

    def _push(self, store: dict, event: dict, send_immediate: bool, kind: str) -> list[dict]:
        now = time.monotonic()
        ip = event["from"]
        payloads: list[dict] = []
        bucket = store.get(ip)
        if bucket and now - bucket["start"] >= self.window:
            summary = self._summary(ip, bucket["pending"], kind)
            if summary:
                payloads.append(summary)
            del store[ip]
            bucket = None
        if bucket is None:
            store[ip] = {
                "start": now,
                "pending": [] if send_immediate else [event],
            }
            if send_immediate:
                payloads.append(notify_failure(event))
        else:
            bucket["pending"].append(event)
        return payloads

    def _expire(self, store: dict, now: float, kind: str) -> list[dict]:
        payloads: list[dict] = []
        for ip in list(store):
            bucket = store[ip]
            if now - bucket["start"] < self.window:
                continue
            summary = self._summary(ip, bucket["pending"], kind)
            if summary:
                payloads.append(summary)
            del store[ip]
        return payloads

    def _summary(self, ip: str, pending: list[dict], kind: str) -> dict | None:
        if not pending:
            return None
        users: list[str] = []
        for event in pending:
            label = event["user"]
            if event.get("invalid_user"):
                label += " (tidak dikenal)"
            if label not in users:
                users.append(label)
        shown = ", ".join(users[:8])
        if len(users) > 8:
            shown += f", +{len(users) - 8}"
        count = len(pending)
        if kind == "password":
            subject = f"[notip {self.host}] SSH gagal: {count} percobaan lagi dari {ip}"
            title = "Ringkasan percobaan SSH gagal"
            note = "Notifikasi pertama untuk alamat ini pada jendela waktu ini sudah dikirim terpisah."
            priority, tags = "urgent", "warning"
        else:
            subject = f"[notip {self.host}] SSH gagal: {count} percobaan publickey dari {ip}"
            title = "Ringkasan percobaan kunci SSH yang ditolak"
            note = "Tidak ada login berhasil dari alamat ini selama jendela waktu tersebut."
            priority, tags = "high", "warning"
        body = (
            f"{title}\n\n"
            f"Server: {self.host}\n"
            f"Dari: {ip}\n"
            f"Jumlah: {count}\n"
            f"Pengguna: {shown}\n"
            f"Mulai: {pending[0]['ts']}\n"
            f"Sampai: {pending[-1]['ts']}\n\n"
            f"{note}\n"
        )
        return {"subject": _subject(subject), "body": body, "priority": priority, "tags": tags}


_NOTIP_PRIORITY = {"min": 1, "low": 2, "default": 3, "high": 4, "urgent": 5, "max": 5}


def notip_topic(cfg: dict | None = None) -> str:
    """Topik Notip mengikuti hostname singkat, atau nama di config.

    Aturan server: diawali huruf atau angka, lalu huruf, angka, titik,
    garis bawah, atau tanda hubung, paling panjang 64 karakter.
    """
    configured = ""
    if cfg:
        configured = str((cfg.get("notip") or {}).get("topic") or "").strip()
    raw = configured or (HOST or "notip").split(".")[0].strip()
    topic = re.sub(r"[^A-Za-z0-9._-]", "-", raw).strip(".-_")
    if not topic or not topic[0].isalnum():
        topic = "notip"
    topic = topic[:64]
    return topic if RE_NOTIP_TOPIC.fullmatch(topic) else "notip"


def notip_ready(cfg: dict) -> bool:
    notip = cfg.get("notip") or {}
    if not notip.get("enabled", True):
        return False
    return bool(
        notip_topic(cfg)
        and notip.get("server")
        and str(notip.get("publish_token") or "").strip()
    )


def notip_priority(value: object) -> int:
    if isinstance(value, bool):
        return 4
    if isinstance(value, (int, float)):
        number = int(value)
        return min(5, max(1, number))
    return _NOTIP_PRIORITY.get(str(value or "high").lower(), 4)


def notip_tags(value: object) -> list[str]:
    if isinstance(value, str):
        parts = [part.strip() for part in value.split(",")]
    elif isinstance(value, list):
        parts = [str(part).strip() for part in value]
    else:
        parts = []
    tags = ["ssh"]
    for part in parts:
        tag = re.sub(r"[^A-Za-z0-9_-]", "-", part).strip("-")[:32]
        if tag and RE_NOTIP_TAG.fullmatch(tag) and tag not in tags:
            tags.append(tag)
        if len(tags) >= MAX_NOTIP_TAGS:
            break
    return tags


def notip_payload(cfg: dict, item: dict) -> dict:
    title = _subject(str(item.get("subject") or ""))[:MAX_NOTIP_TITLE]
    body = str(item.get("body") or "").strip() or title or "Notifikasi notip"
    return {
        "topic": notip_topic(cfg),
        "title": title or None,
        "body": body[:MAX_NOTIP_BODY],
        "priority": notip_priority(item.get("priority")),
        "tags": notip_tags(item.get("tags") or "warning"),
        "sender": HOST,
    }


def notip_send(notip_cfg: dict, item: dict, cfg: dict) -> str:
    payload = notip_payload(cfg, item)
    if payload["title"] is None:
        payload.pop("title")
    token = str(notip_cfg.get("publish_token") or "").strip()
    if not token:
        raise RuntimeError("publish_token Notip belum diisi")
    request = urllib.request.Request(
        notip_cfg["server"].rstrip("/") + "/api/v1/messages",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "notip-monitor/1.00",
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        raw = response.read().decode("utf-8", errors="replace")
        if response.status < 200 or response.status >= 300:
            raise RuntimeError(f"HTTP {response.status}")
    try:
        decoded = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError("respons Notip bukan JSON") from exc
    message_id = str(decoded.get("id") or "").strip() if isinstance(decoded, dict) else ""
    if not message_id:
        raise RuntimeError("server Notip tidak mengembalikan id")
    return message_id


def deliver(cfg: dict, item: dict, stop: threading.Event) -> bool:
    notip_cfg = cfg["notip"]
    if not notip_cfg.get("enabled", True):
        return False
    if not notip_ready(cfg):
        return False
    retries = 1 if stop.is_set() else int(notip_cfg.get("retries", 3))
    last = "gagal"
    for attempt in range(retries):
        try:
            message_id = notip_send(notip_cfg, item, cfg)
            write_event(
                {
                    "dir": "sys",
                    "event": "notip_sent",
                    "subject": item["subject"],
                    "id": message_id,
                    "topic": notip_topic(cfg),
                }
            )
            return True
        except urllib.error.HTTPError as exc:
            last = f"HTTP {exc.code}"
        except Exception as exc:
            last = f"{exc.__class__.__name__}: {exc}"
        if attempt + 1 < retries:
            stop.wait(min(2**attempt, 5))
    write_event(
        {
            "dir": "sys",
            "event": "notip_failed",
            "subject": item["subject"],
            "message": last[:300],
        }
    )
    return False


class JournalHandle:
    def __init__(self) -> None:
        self._proc: subprocess.Popen | None = None
        self._lock = threading.Lock()

    def set(self, proc: subprocess.Popen | None) -> None:
        with self._lock:
            self._proc = proc

    def stop(self) -> None:
        with self._lock:
            proc = self._proc
        if proc is not None and proc.poll() is None:
            proc.terminate()


_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}
_REPLAY_WINDOW_SECONDS = 1800
_OFFSET_PATH = STATE_DIR / "auth.offset"


_ISO_STAMP = re.compile(
    r"^(?P<head>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})"
    r"(?P<frac>\.\d+)?"
    r"(?P<tz>Z|[+-]\d{2}:?\d{2})?$"
)


def _from_iso_token(token: str) -> datetime | None:
    """Terima cap waktu ISO dari rsyslog 22.04–26.04, termasuk pecahan nanodetik dan akhiran Z.

    Python 3.10 menolak pecahan lebih dari 6 digit dan akhiran Z.
    """
    match = _ISO_STAMP.match(token)
    if not match:
        return None
    frac = match.group("frac") or ""
    if len(frac) > 7:
        frac = frac[:7]
    tz = match.group("tz") or ""
    if tz == "Z":
        tz = "+00:00"
    elif len(tz) == 5:
        tz = tz[:3] + ":" + tz[3:]
    text = match.group("head").replace(" ", "T", 1) + frac + tz
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _parse_log_time(line: str, now: datetime) -> datetime | None:
    token = line.split(" ", 1)[0]
    if len(token) >= 19 and token[4] == "-":
        ts = _from_iso_token(token)
        if ts is not None:
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=now.tzinfo)
            return ts
    match = re.match(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\b", line)
    if not match or match.group(1) not in _MONTHS:
        return None
    try:
        ts = datetime(
            now.year,
            _MONTHS[match.group(1)],
            int(match.group(2)),
            int(match.group(3)),
            int(match.group(4)),
            int(match.group(5)),
            tzinfo=now.tzinfo,
        )
    except ValueError:
        return None
    if (now - ts).total_seconds() < -86400:
        ts = ts.replace(year=ts.year - 1)
    return ts


def line_is_recent(line: str, window_seconds: float = _REPLAY_WINDOW_SECONDS) -> bool:
    now = datetime.now().astimezone()
    ts = _parse_log_time(line, now)
    if ts is None:
        return False
    delta = (now - ts).total_seconds()
    return -120 <= delta <= window_seconds


class _OffsetStore:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._fh = path.open("a+")
        _give_to_project_owner(self._fh)

    def load(self) -> tuple[int, int] | None:
        self._fh.seek(0)
        parts = self._fh.read().split()
        if len(parts) != 2:
            return None
        try:
            return int(parts[0]), int(parts[1])
        except ValueError:
            return None

    def save(self, inode: int, offset: int) -> None:
        self._fh.seek(0)
        self._fh.truncate()
        self._fh.write(f"{inode} {offset}\n")
        self._fh.flush()

    def close(self) -> None:
        self._fh.close()


def follow_file(path: str, stop: threading.Event, offset_path: Path | None = None):
    """Ikuti auth.log. Tanpa catatan offset, login ~30 menit terakhir ikut dibaca
    supaya restart tidak menelan peristiwa yang baru terjadi.
    """
    store = _OffsetStore(offset_path or _OFFSET_PATH)
    handle = None
    inode = None
    pending = b""
    replay_until = 0
    first = True
    saved = store.load()
    try:
        while not stop.is_set():
            if handle is None:
                try:
                    handle = open(path, "rb")
                    st = os.fstat(handle.fileno())
                    inode = st.st_ino
                    if first and saved and saved[0] == inode and 0 <= saved[1] <= st.st_size:
                        handle.seek(saved[1])
                        replay_until = saved[1]
                    elif first:
                        start = max(0, st.st_size - 262144)
                        handle.seek(start)
                        if start:
                            handle.readline()
                        replay_until = st.st_size
                    else:
                        replay_until = 0
                    pending = b""
                    first = False
                except OSError as exc:
                    log_once("authlog", f"Tidak bisa membaca {path}: {exc}")
                    if handle is not None:
                        handle.close()
                        handle = None
                    stop.wait(2)
                    continue
            data = handle.read(4096)
            if data:
                pending += data
                while b"\n" in pending:
                    raw, pending = pending.split(b"\n", 1)
                    offset = handle.tell() - len(pending)
                    try:
                        store.save(inode, offset)
                    except OSError:
                        pass
                    text = raw.decode("utf-8", "replace")
                    if offset <= replay_until and not line_is_recent(text):
                        continue
                    yield text
                continue
            try:
                handle.seek(handle.tell())
            except OSError:
                handle.close()
                handle = None
                continue
            try:
                st = os.stat(path)
            except OSError:
                handle.close()
                handle = None
                pending = b""
                stop.wait(1)
                continue
            position = handle.tell() - len(pending)
            if st.st_ino != inode or st.st_size < position:
                handle.close()
                handle = None
                pending = b""
                continue
            stop.wait(0.4)
    finally:
        if handle is not None:
            handle.close()
        store.close()


# OpenSSH 8.9/9.6 memakai proses sshd. OpenSSH 9.8+ (Ubuntu 26.04, dan
# 24.04 yang sudah ditingkatkan) memakai sshd-auth serta sshd-session.
_JOURNAL_CMD = [
    "journalctl",
    "-f",
    "--since",
    "now",
    "-o",
    "json",
    "-q",
    "_COMM=sshd",
    "+",
    "_COMM=sshd-auth",
    "+",
    "_COMM=sshd-session",
    "+",
    "SYSLOG_IDENTIFIER=sshd",
    "+",
    "SYSLOG_IDENTIFIER=sshd-auth",
    "+",
    "SYSLOG_IDENTIFIER=sshd-session",
]


def follow_journal(stop: threading.Event, journal: JournalHandle):
    while not stop.is_set():
        proc = subprocess.Popen(
            _JOURNAL_CMD,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        journal.set(proc)
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                if stop.is_set():
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                message = obj.get("MESSAGE", "")
                if isinstance(message, str) and message:
                    yield message
        finally:
            journal.set(None)
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
        if not stop.is_set():
            write_event(
                {"dir": "sys", "event": "error", "message": "journalctl berhenti, mencoba lagi"}
            )
            stop.wait(2)


def choose_source(cfg: dict) -> tuple[str, str]:
    path = str(cfg["auth_log"])
    if path and os.path.isfile(path) and os.access(path, os.R_OK):
        return "file", path
    return "journal", ""


def inbound_loop(
    cfg: dict,
    stop: threading.Event,
    mailq: queue.Queue,
    mailer: FailureMailer,
    journal: JournalHandle,
) -> None:
    source, path = choose_source(cfg)
    write_event({"dir": "sys", "event": "watch", "source": source, "path": path or "journald"})
    follower = follow_file(path, stop) if source == "file" else follow_journal(stop, journal)
    for message in follower:
        if stop.is_set():
            break
        event = parse_any(message)
        if event is None:
            continue
        event = write_event(event)
        if event["event"] == "accepted":
            mailer.accepted(event["from"])
            mailq.put(notify_accepted(event))
        elif event["event"] == "failed":
            for item in mailer.password_failure(event):
                mailq.put(item)
        elif event["event"] == "failed_publickey":
            for item in mailer.publickey_failure(event):
                mailq.put(item)


def poll_loop(
    cfg: dict,
    stop: threading.Event,
    mailq: queue.Queue,
    mailer: FailureMailer,
) -> None:
    active: dict[int, dict] = {}
    primed = False
    while not stop.is_set():
        try:
            current = scan_outbound()
        except Exception as exc:
            log_once("scan", f"Gagal memindai koneksi SSH keluar: {exc}")
            stop.wait(cfg["poll_seconds"])
            continue
        if not primed:
            for rec in current.values():
                write_event({**rec, "event": "adopted"})
            active = current
            primed = True
        else:
            new_active: dict[int, dict] = {}
            for inode, rec in current.items():
                if inode in active:
                    new_active[inode] = active[inode]
                else:
                    event = write_event({**rec, "event": "connected"})
                    new_active[inode] = {**rec, "since": event["ts"]}
                    mailq.put(notify_outbound(event))
            for inode, rec in active.items():
                if inode not in current:
                    write_event({**rec, "event": "disconnected"})
            active = new_active
        for item in mailer.flush():
            mailq.put(item)
        stop.wait(cfg["poll_seconds"])


def notify_loop(cfg: dict, mailq: queue.Queue, stop: threading.Event) -> None:
    while True:
        item = mailq.get()
        if item is None:
            mailq.task_done()
            return
        try:
            deliver(cfg, item, stop)
        except Exception as exc:
            write_event(
                {
                    "dir": "sys",
                    "event": "notip_failed",
                    "subject": str(item.get("subject", ""))[:200],
                    "message": str(exc)[:300],
                }
            )
        finally:
            mailq.task_done()


def _guard(name: str, fn, stop: threading.Event) -> None:
    try:
        fn()
    except Exception:
        write_event(
            {
                "dir": "sys",
                "event": "error",
                "message": f"thread {name} berhenti\n{traceback.format_exc()[-800:]}",
            }
        )
        stop.set()


def acquire_lock():
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    path = STATE_DIR / "notip.lock"
    handle = path.open("a+")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("notip sudah berjalan.", file=sys.stderr)
        sys.exit(1)
    handle.seek(0)
    handle.truncate()
    handle.write(str(os.getpid()))
    handle.flush()
    _give_to_project_owner(handle)
    return handle


def notify_ready(cfg: dict) -> bool:
    return notip_ready(cfg)


def run(cfg: dict) -> int:
    global _config
    _config = cfg
    lock_handle = acquire_lock()
    stop = threading.Event()
    journal = JournalHandle()
    mailq: queue.Queue = queue.Queue()
    mailer = FailureMailer(cfg["failed_window_seconds"], HOST)
    state = {"signal": False}

    def on_signal(signum, _frame) -> None:
        state["signal"] = True
        stop.set()
        journal.stop()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    write_event(
        {
            "dir": "sys",
            "event": "started",
            "notip": "ready" if notify_ready(cfg) else "disabled",
            "server": cfg["notip"]["server"],
            "topic": notip_topic(cfg),
            "pid": os.getpid(),
        }
    )
    threads = [
        threading.Thread(
            target=_guard,
            args=("inbound", lambda: inbound_loop(cfg, stop, mailq, mailer, journal), stop),
            name="inbound",
        ),
        threading.Thread(
            target=_guard,
            args=("poll", lambda: poll_loop(cfg, stop, mailq, mailer), stop),
            name="poll",
        ),
        threading.Thread(
            target=_guard,
            args=("notify", lambda: notify_loop(cfg, mailq, stop), stop),
            name="notify",
        ),
    ]
    for thread in threads:
        thread.start()
    try:
        while not stop.wait(1):
            for thread in threads:
                if not thread.is_alive():
                    stop.set()
                    journal.stop()
                    break
    finally:
        stop.set()
        journal.stop()
        threads[0].join(timeout=5)
        threads[1].join(timeout=5)
        mailq.put(None)
        threads[2].join(timeout=30)
        lock_handle.close()
    # SIGTERM/SIGINT harus keluar 0 supaya `systemctl stop` tidak menyalakan ulang layanan.
    if state["signal"]:
        return 0
    return 1


def test_notip(cfg: dict) -> int:
    global _config
    _config = cfg
    try:
        Path(cfg["log_file"]).parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    if not notify_ready(cfg):
        print("Notifikasi Notip dimatikan di config.json", file=sys.stderr)
        return 1
    topic = notip_topic(cfg)
    item = {
        "subject": f"[notip {HOST}] Percobaan Notip",
        "body": (
            "Ini notifikasi percobaan dari notip.\n\n"
            f"Server: {HOST}\n"
            f"Waktu: {now_iso()}\n"
            f"Topik: {topic}\n"
            "Bila pesan ini sampai di aplikasi Notip, pengiriman alert sudah benar.\n"
        ),
        "priority": "high",
        "tags": "white_check_mark",
    }
    if not deliver(cfg, item, threading.Event()):
        print("Notifikasi percobaan gagal dikirim. Lihat pesan di atas.", file=sys.stderr)
        return 1
    print(f"Notifikasi percobaan dikirim ke {cfg['notip']['server']} topik {topic}")
    print("Langganan topik itu di aplikasi Notip.")
    return 0


def self_test() -> int:
    failures: list[str] = []

    def check(name: str, cond: bool) -> None:
        if cond:
            print(f"OK  {name}")
        else:
            failures.append(name)
            print(f"FAIL {name}")

    ip, port = parse_proc_addr("0100007F:0016")
    check("ipv4", ip == "127.0.0.1" and port == 22)
    ip6, port6 = parse_proc_addr("00000000000000000000000001000000:0016")
    check("ipv6", ip6 == "::1" and port6 == 22)

    accepted = parse_any(
        "Dec  4 10:00:00 nginx-gw sshd[10]: Accepted publickey for dedy from 203.0.113.10 port 54321 ssh2: ED25519 SHA256:abc"
    )
    check(
        "accepted",
        accepted is not None
        and accepted["event"] == "accepted"
        and accepted["user"] == "dedy"
        and accepted["method"] == "publickey"
        and accepted["from"] == "203.0.113.10"
        and accepted["port"] == 54321,
    )
    failed = parse_any(
        "2026-12-04T10:00:00+07:00 nginx-gw sshd[11]: Failed password for invalid user admin from 198.51.100.2 port 22 ssh2"
    )
    check(
        "failed-password",
        failed is not None
        and failed["event"] == "failed"
        and failed["invalid_user"] is True
        and failed["user"] == "admin"
        and failed["method"] == "password",
    )
    publickey = parse_any(
        "Failed publickey for dedy from 2001:db8::5 port 2222 ssh2: RSA SHA256:xx"
    )
    check(
        "failed-publickey",
        publickey is not None
        and publickey["event"] == "failed_publickey"
        and publickey["from"] == "2001:db8::5"
        and publickey["port"] == 2222,
    )
    closed = parse_any("Disconnected from user dedy 203.0.113.10 port 54321")
    check(
        "closed",
        closed is not None and closed["event"] == "closed" and closed["user"] == "dedy",
    )
    check(
        "preauth-ignored",
        parse_any("Disconnected from authenticating user dedy 203.0.113.10 port 22 [preauth]")
        is None,
    )
    check(
        "sudo-ignored",
        parse_any("Dec  4 03:00:55 nginx-gw sudo[1]: dedy : TTY=/dev/pts/2 ; USER=root") is None,
    )
    openssh10 = parse_any(
        "2026-12-04T03:25:21+00:00 nginx-gw sshd-auth[26170]: Accepted password for dedy from 10.1.9.10 port 59829 ssh2"
    )
    check(
        "sshd-auth",
        openssh10 is not None
        and openssh10["event"] == "accepted"
        and openssh10["user"] == "dedy"
        and openssh10["from"] == "10.1.9.10"
        and openssh10["port"] == 59829,
    )
    closed10 = parse_any(
        "2026-12-04T03:27:17+00:00 nginx-gw sshd-session[31023]: Disconnected from user dedy 10.1.9.10 port 61681"
    )
    check(
        "sshd-session",
        closed10 is not None and closed10["event"] == "closed" and closed10["user"] == "dedy",
    )
    jammy = parse_any(
        "Dec  4 10:40:01 nginx-gw sshd[12345]: Accepted publickey for dedy from 203.0.113.10 port 54321 ssh2: ED25519 SHA256:abc"
    )
    check(
        "ubuntu2204-sshd",
        jammy is not None
        and jammy["event"] == "accepted"
        and jammy["method"] == "publickey"
        and jammy["user"] == "dedy"
        and jammy["from"] == "203.0.113.10",
    )
    noble = parse_any(
        "2024-06-01T10:40:01.583165230+00:00 nginx-gw sshd[88]: Failed password for invalid user admin from 198.51.100.2 port 22 ssh2"
    )
    check(
        "ubuntu2404-sshd",
        noble is not None
        and noble["event"] == "failed"
        and noble["invalid_user"] is True
        and noble["user"] == "admin",
    )
    resolute = parse_any(
        "2026-12-04T03:25:21.123456Z nginx-gw sshd-auth[9]: Accepted password for dedy from 2001:db8::5 port 22 ssh2"
    )
    check(
        "ubuntu2604-sshd-auth",
        resolute is not None
        and resolute["event"] == "accepted"
        and resolute["from"] == "2001:db8::5",
    )
    check("iso-nanos", _from_iso_token("2024-06-01T10:40:01.583165230+00:00") is not None)
    check("iso-z", _from_iso_token("2026-12-04T03:25:21.123456Z") is not None)
    check("iso-basic-offset", _from_iso_token("2022-04-21T10:40:01+0000") is not None)
    stamp = datetime.now().astimezone().isoformat(timespec="seconds")
    check("recent-now", line_is_recent(f"{stamp} nginx-gw sshd-auth[1]: Accepted password for dedy from 10.1.9.10 port 22 ssh2"))
    check("recent-old", not line_is_recent("Jan  1 00:00:01 nginx-gw sshd-auth[1]: Accepted password for old from 1.1.1.1 port 22 ssh2"))

    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "auth.log"
        offset_path = Path(tmp) / "auth.offset"
        old = "Jan  1 00:00:01 host sshd-auth[1]: Accepted password for old from 1.1.1.1 port 22 ssh2\n"
        recent = f"{stamp} host sshd-auth[2]: Accepted password for dedy from 10.1.9.10 port 22 ssh2\n"
        log_path.write_text(old + recent, encoding="utf-8")
        stop = threading.Event()
        followed: list[str] = []

        def _read() -> None:
            for line in follow_file(str(log_path), stop, offset_path):
                followed.append(line)

        reader = threading.Thread(target=_read, daemon=True)
        reader.start()
        time.sleep(0.8)
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(
                f"{stamp} host sshd-session[3]: Disconnected from user dedy 10.1.9.10 port 22\n"
            )
        time.sleep(1.2)
        stop.set()
        reader.join(timeout=2)
        joined = "\n".join(followed)
        check("follow-recent", "for dedy from 10.1.9.10" in joined and "Disconnected from user dedy" in joined)
        check("follow-skip-old", "for old" not in joined)

    table = load_tcp_inodes()
    check("tcp-table", isinstance(table, dict) and all(isinstance(k, int) for k in table))
    outbound = scan_outbound()
    check("scan", isinstance(outbound, dict))

    mailer = FailureMailer(600, "nginx-gw")
    base = {
        "event": "failed",
        "user": "admin",
        "from": "1.1.1.1",
        "port": 22,
        "method": "password",
        "invalid_user": False,
        "ts": "t1",
        "host": "nginx-gw",
    }
    first = mailer.password_failure(base)
    second = mailer.password_failure({**base, "ts": "t2", "user": "root"})
    check("password-immediate", len(first) == 1 and second == [])
    mailer._password["1.1.1.1"]["start"] -= 601
    due = mailer.flush()
    check("password-summary", len(due) == 1 and "1 percobaan lagi" in due[0]["subject"])

    pk = {
        "event": "failed_publickey",
        "user": "dedy",
        "from": "9.9.9.9",
        "port": 22,
        "method": "publickey",
        "invalid_user": False,
        "ts": "t",
        "host": "nginx-gw",
    }
    check("publickey-quiet", mailer.publickey_failure(pk) == [])
    mailer.publickey_failure({**pk, "ts": "t2"})
    mailer.accepted("9.9.9.9")
    check("publickey-cleared", mailer.flush() == [] and "9.9.9.9" not in mailer._publickey)

    mailer.publickey_failure(pk)
    mailer._publickey["9.9.9.9"]["start"] -= 601
    pk_due = mailer.flush()
    check("publickey-summary", len(pk_due) == 1 and "publickey" in pk_due[0]["subject"])

    check("notip-topic-hostname", notip_topic() == re.sub(r"[^A-Za-z0-9._-]", "-", HOST.split(".")[0]).strip(".-_")[:64])
    check(
        "notip-ready",
        notip_ready(
            {
                "notip": {
                    "enabled": True,
                    "server": NOTIP_DEFAULT_SERVER,
                    "publish_token": "test-token",
                }
            }
        )
        is True,
    )
    check(
        "notip-ready-needs-token",
        notip_ready({"notip": {"enabled": True, "server": NOTIP_DEFAULT_SERVER}}) is False,
    )
    check(
        "notip-disabled",
        notip_ready(
            {
                "notip": {
                    "enabled": False,
                    "server": NOTIP_DEFAULT_SERVER,
                    "publish_token": "test-token",
                }
            }
        )
        is False,
    )
    check("notip-legacy-server", _notip_server("https://ntfy.sh") == NOTIP_DEFAULT_SERVER)
    sample = notip_payload(
        {"notip": {"topic": ""}},
        {"subject": "SSH masuk", "body": "uji", "priority": "urgent", "tags": "warning"},
    )
    check(
        "notip-payload",
        sample["topic"] == notip_topic()
        and sample["priority"] == 5
        and sample["tags"] == ["ssh", "warning"]
        and sample["body"] == "uji",
    )

    if failures:
        print(f"{len(failures)} gagal: {', '.join(failures)}")
        return 1
    print("semua uji lulus")
    return 0


def default_config_path() -> Path:
    system = CONFIG_DIR / "config.json"
    local = BASE / "config.json"
    if system.is_file() and os.access(system, os.R_OK):
        return system
    if local.is_file():
        return local
    return system


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Daemon pemantau SSH masuk dan SSH keluar")
    parser.add_argument("--config", default=str(default_config_path()))
    parser.add_argument("--self-test", action="store_true", help="uji parser lalu keluar")
    parser.add_argument("--test-notip", "--test-ntfy", dest="test_notip", action="store_true", help="kirim satu notifikasi percobaan")
    return parser.parse_args()


def main() -> int:
    if sys.version_info < (3, 10):
        print("notip membutuhkan Python 3.10 atau lebih baru.", file=sys.stderr)
        return 1
    args = parse_args()
    if args.self_test:
        return self_test()
    cfg = load_config(Path(args.config))
    if args.test_notip:
        return test_notip(cfg)
    if os.geteuid() != 0:
        print(
            "notip harus dijalankan sebagai root agar dapat membaca log SSH dan proses semua pengguna.",
            file=sys.stderr,
        )
        print(f"Pasang layanan: sudo bash {BASE / 'install.sh'}", file=sys.stderr)
        return 1
    try:
        return run(cfg)
    except Exception:
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
