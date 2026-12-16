#!/bin/bash
# Pasang notip ke /usr/sbin dan jalankan sebagai layanan systemd.
# Token publish disimpan di /etc/notip/.env (0600), bukan di config.json.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Jalankan sebagai root: sudo bash $0" >&2
  exit 1
fi

if [[ -f /etc/systemd/system/checklah.service ]]; then
  systemctl disable --now checklah.service
  rm -f /etc/systemd/system/checklah.service /usr/sbin/checklah
fi

install -d -m 0750 /etc/notip /var/lib/notip /var/log/notip
install -m 0755 "$ROOT/notip.py" /usr/sbin/notip
install -m 0644 "$ROOT/notip.service" /etc/systemd/system/notip.service

# One-shot .env drop (mode 0600). Preferred over putting token in JSON.
for src in "$ROOT/.env" "$ROOT/.env.migrate" "$ROOT/credentials.migrate"; do
  if [[ -f "$src" ]]; then
    if [[ ! -f /etc/notip/.env ]]; then
      install -m 0600 -o root -g root "$src" /etc/notip/.env
      # Normalize credentials.migrate format if needed (already KEY=VALUE).
      echo "Env dipasang dari $(basename "$src") -> /etc/notip/.env"
    fi
    if [[ "$(basename "$src")" != ".env" ]]; then
      shred -u "$src" 2>/dev/null || rm -f "$src"
    fi
    break
  fi
done

# Rename legacy credentials file if present.
if [[ -f /etc/notip/credentials && ! -f /etc/notip/.env ]]; then
  mv /etc/notip/credentials /etc/notip/.env
  chmod 0600 /etc/notip/.env
  echo "Credentials lama dipindah ke /etc/notip/.env"
elif [[ -f /etc/notip/credentials && -f /etc/notip/.env ]]; then
  rm -f /etc/notip/credentials
fi

if [[ ! -f /etc/notip/config.json ]]; then
  if [[ -f "$ROOT/config.example.json" ]]; then
    install -m 0640 "$ROOT/config.example.json" /etc/notip/config.json
  else
    install -m 0640 "$ROOT/config.json" /etc/notip/config.json
  fi
else
  echo "Config yang sudah ada tidak ditimpa: /etc/notip/config.json"
  python3 - "$ROOT" <<'PY'
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
installed = Path("/etc/notip/config.json")
source_path = root / "config.example.json"
if not source_path.is_file():
    source_path = root / "config.json"
source = json.loads(source_path.read_text(encoding="utf-8"))
data = json.loads(installed.read_text(encoding="utf-8"))
changed = False
if not isinstance(data.get("notip"), dict):
    legacy = data.get("ntfy") if isinstance(data.get("ntfy"), dict) else {}
    notip = dict(source.get("notip") or {})
    if "enabled" in legacy:
        notip["enabled"] = legacy["enabled"]
    if "retries" in legacy:
        notip["retries"] = legacy["retries"]
    data["notip"] = notip
    changed = True
if "ntfy" in data:
    data.pop("ntfy", None)
    changed = True
notip = data.get("notip") if isinstance(data.get("notip"), dict) else {}
if isinstance(notip, dict) and "publish_token" in notip:
    notip.pop("publish_token", None)
    data["notip"] = notip
    changed = True
if changed:
    installed.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print("Config JSON dibersihkan (tanpa publish_token).")
PY
fi

# Create/migrate /etc/notip/.env (root-only).
NOTIP_INSTALL_ROOT="$ROOT" python3 <<'PY'
import json
import os
import stat
from pathlib import Path

env_path = Path("/etc/notip/.env")
legacy_cred = Path("/etc/notip/credentials")
etc_cfg = Path("/etc/notip/config.json")
root = Path(os.environ.get("NOTIP_INSTALL_ROOT") or "/home/dedy/notip")
candidates = [etc_cfg, root / "config.json"]


def read_token_file(path: Path) -> str:
    if not path.is_file():
        return ""
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("export "):
            line = line[7:].strip()
        if line.startswith("NOTIP_PUBLISH_TOKEN="):
            value = line.split("=", 1)[1].strip().strip('"').strip("'")
            return value
    return ""


existing = read_token_file(env_path) or read_token_file(legacy_cred)
token = existing or str(os.environ.get("NOTIP_PUBLISH_TOKEN") or "").strip()

for path in candidates:
    if token or not path.is_file():
        continue
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        continue
    notip = data.get("notip") if isinstance(data, dict) else None
    if not isinstance(notip, dict):
        continue
    candidate = str(notip.get("publish_token") or "").strip()
    if candidate:
        token = candidate

if not token:
    print("PERINGATAN: NOTIP_PUBLISH_TOKEN belum ada.")
    print("  Buat: printf 'NOTIP_PUBLISH_TOKEN=...\\n' | sudo tee /etc/notip/.env >/dev/null")
    print("  Lalu: sudo chmod 600 /etc/notip/.env && sudo systemctl restart notip")
else:
    env_path.write_text(f"NOTIP_PUBLISH_TOKEN={token}\n", encoding="utf-8")
    os.chmod(env_path, stat.S_IRUSR | stat.S_IWUSR)
    os.chown(env_path, 0, 0)
    print("Env: /etc/notip/.env (0600)")
    if legacy_cred.is_file():
        legacy_cred.unlink()
        print("Dihapus /etc/notip/credentials (diganti .env)")

for path in candidates:
    if not path.is_file():
        continue
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        continue
    notip = data.get("notip") if isinstance(data, dict) else None
    if not isinstance(notip, dict) or "publish_token" not in notip:
        continue
    notip.pop("publish_token", None)
    data["notip"] = notip
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"Dihapus publish_token dari {path}")
PY

if [[ ! -f /var/lib/notip/auth.offset && -f /var/lib/checklah/auth.offset ]]; then
  install -m 0640 /var/lib/checklah/auth.offset /var/lib/notip/auth.offset
fi
if [[ ! -f /var/log/notip/notip.log && -f /var/log/checklah/checklah.log ]]; then
  install -m 0640 /var/log/checklah/checklah.log /var/log/notip/notip.log
fi
chown root:root /etc/notip/config.json /var/lib/notip /var/log/notip /usr/sbin/notip
chmod 0640 /etc/notip/config.json
if [[ -f /etc/notip/.env ]]; then
  chown root:root /etc/notip/.env
  chmod 0600 /etc/notip/.env
fi

systemctl daemon-reload
systemctl enable notip.service
systemctl restart notip.service
sleep 1
systemctl --no-pager --full status notip.service
echo
echo "Program: /usr/sbin/notip"
echo "Config:  /etc/notip/config.json"
echo "Env:     /etc/notip/.env  (NOTIP_PUBLISH_TOKEN, mode 0600)"
echo "Log:     /var/log/notip/notip.log"
echo "Server Notip: $(python3 -c 'import json; print(json.load(open("/etc/notip/config.json")).get("notip", {}).get("server", "https://www.notip.web.id"))')"
echo "Topik Notip: $(hostname -s)"
echo "Langganan topik itu di aplikasi Notip."
