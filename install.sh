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
echo "Topik ntfy: $(hostname -s)"
