#!/bin/bash
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
# Lien WireGuard pour svcprobe — déployé par Ansible (wglink-monitoring),
# NE PAS ÉDITER SUR L'HÔTE.
#
# Usage : wglink-metrics.sh check|metrics <lien> <interface> <âge max en s>
#   check   : code 0 si la dernière poignée de main date de moins de <âge max>
#             (sonde `up` → service_up{service="wglink-<lien>"}, alerte ServiceDown) ;
#   metrics : wglink_handshake_age_seconds, wglink_rx_bytes, wglink_tx_bytes.
#
# AUCUNE ligne `# HELP` / `# TYPE` : plusieurs liens par machine passent par le
# MÊME svcprobe ; un HELP en double ferait rejeter tout le scrape. Séries
# « untyped », distinguées par `wglink`. Jamais de clé ni d'adresse de pair ici.

set -uo pipefail

MODE="${1:?check|metrics}"
LINK="${2:?link}"
IFACE="${3:?interface}"
MAX_AGE="${4:?max age}"
NOW=$(date +%s)

# Un seul pair par interface (lien point à point) : première ligne.
LAST=$(wg show "${IFACE}" latest-handshakes 2>/dev/null | awk 'NR==1 {print $2}')
if [ -z "${LAST}" ] || [ "${LAST}" = "0" ]; then
  AGE=-1
else
  AGE=$((NOW - LAST))
fi

if [ "${MODE}" = "check" ]; then
  [ "${AGE}" -ge 0 ] && [ "${AGE}" -le "${MAX_AGE}" ]
  exit $?
fi

LBL="wglink=\"${LINK}\""
echo "wglink_handshake_age_seconds{${LBL}} ${AGE}"
read -r RX TX < <(wg show "${IFACE}" transfer 2>/dev/null | awk 'NR==1 {print $2, $3}')
echo "wglink_rx_bytes{${LBL}} ${RX:-0}"
echo "wglink_tx_bytes{${LBL}} ${TX:-0}"
