#!/bin/bash
# Pasang notip ke /usr/sbin dan jalankan sebagai layanan systemd.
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

if [[ ! -f /etc/notip/config.json ]]; then
  install -m 0640 "$ROOT/config.json" /etc/notip/config.json
else
  echo "Config yang sudah ada tidak ditimpa: /etc/notip/config.json"
  python3 - "$ROOT/config.json" <<'PY'
import json
import sys
from pathlib import Path

installed = Path("/etc/notip/config.json")
source = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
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
if changed:
    installed.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print("Config diarahkan ke server Notip.")
PY
fi

if [[ ! -f /var/lib/notip/auth.offset && -f /var/lib/checklah/auth.offset ]]; then
  install -m 0640 /var/lib/checklah/auth.offset /var/lib/notip/auth.offset
fi
if [[ ! -f /var/log/notip/notip.log && -f /var/log/checklah/checklah.log ]]; then
  install -m 0640 /var/log/checklah/checklah.log /var/log/notip/notip.log
fi
chown root:root /etc/notip/config.json /var/lib/notip /var/log/notip /usr/sbin/notip

systemctl daemon-reload
systemctl enable notip.service
systemctl restart notip.service
sleep 1
systemctl --no-pager --full status notip.service
echo
echo "Program: /usr/sbin/notip"
echo "Config:  /etc/notip/config.json"
echo "Log:     /var/log/notip/notip.log"
echo "Server Notip: $(python3 -c 'import json; print(json.load(open("/etc/notip/config.json")).get("notip", {}).get("server", "https://www.notip.web.id"))')"
echo "Topik Notip: $(hostname -s)"
echo "Langganan topik itu di aplikasi Notip."
