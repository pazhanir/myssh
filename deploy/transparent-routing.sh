#!/usr/bin/env bash
set -euo pipefail

# Optional helper for --transparent mode on Linux VMs (mmproxy pattern).
# Lets local sshd see the real client source IP instead of 127.0.0.1/bridge IP.
# Usage: sudo ./transparent-routing.sh [up|down] [sshd_port]

ACTION="${1:-up}"
SSHD_PORT="${2:-22}"
TABLE_ID=123
FWMARK=0x70

if [[ "$ACTION" == "up" ]]; then
  # Mark return TCP traffic from local sshd so it routes via lo back to mysshd
  # instead of leaving via the default gateway.
  iptables -t mangle -C OUTPUT -p tcp --sport "$SSHD_PORT" -j MARK --set-mark "$FWMARK" 2>/dev/null || \
    iptables -t mangle -A OUTPUT -p tcp --sport "$SSHD_PORT" -j MARK --set-mark "$FWMARK"
  ip rule add fwmark "$FWMARK" lookup "$TABLE_ID" 2>/dev/null || true
  ip route add local 0.0.0.0/0 dev lo table "$TABLE_ID" 2>/dev/null || true
  echo "Enabled IP_TRANSPARENT local return routing for sport=$SSHD_PORT (table=$TABLE_ID fwmark=$FWMARK)."
  echo "Note: ensure mysshd.service has CAP_NET_ADMIN and --transparent enabled."
elif [[ "$ACTION" == "down" ]]; then
  iptables -t mangle -D OUTPUT -p tcp --sport "$SSHD_PORT" -j MARK --set-mark "$FWMARK" 2>/dev/null || true
  ip route del local 0.0.0.0/0 dev lo table "$TABLE_ID" 2>/dev/null || true
  ip rule del fwmark "$FWMARK" lookup "$TABLE_ID" 2>/dev/null || true
  echo "Removed IP_TRANSPARENT local return routing."
else
  echo "usage: $0 [up|down] [sshd_port]" >&2
  exit 2
fi
