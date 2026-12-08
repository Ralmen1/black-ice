#!/usr/bin/env bash
set -euo pipefail

# One-step systemd installer for Black ICE Universal Log Agent
# Usage:
#   sudo bash install-agent.sh --server http://BLACK_ICE:8787 --token YOUR_TOKEN --node web-01

SERVER=""
TOKEN=""
NODE="$(hostname)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER="$2"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    --node) NODE="$2"; shift 2 ;;
    *) echo "Unknown arg: $1"; exit 1 ;;
  esac
done

if [[ -z "$SERVER" || -z "$TOKEN" ]]; then
  echo "Usage: sudo bash install-agent.sh --server http://HOST:8787 --token TOKEN [--node NAME]"
  exit 1
fi

install -d -m 755 /opt/black-ice-agent /etc/black-ice-agent
cp -f "$(dirname "$0")/black_ice_agent.py" /opt/black-ice-agent/black_ice_agent.py
chmod 755 /opt/black-ice-agent/black_ice_agent.py

cat > /etc/black-ice-agent/config.json <<EOF
{
  "server_url": "${SERVER}",
  "ingest_token": "${TOKEN}",
  "node_id": "${NODE}",
  "interval_sec": 15,
  "services": ["nginx", "ssh"],
  "log_files": {
    "nginx-error": "/var/log/nginx/error.log",
    "auth": "/var/log/auth.log"
  }
}
EOF
chmod 600 /etc/black-ice-agent/config.json

cat > /etc/systemd/system/black-ice-agent.service <<'EOF'
[Unit]
Description=Black ICE Universal Log Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/black-ice-agent/black_ice_agent.py --config /etc/black-ice-agent/config.json
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now black-ice-agent.service
systemctl is-active black-ice-agent.service
echo "Black ICE agent installed and running for node=${NODE}"
