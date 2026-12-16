#!/bin/bash
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
# Métriques d'une instance BTCPay pour svcprobe — déployé par Ansible
# (btcpay-monitoring), NE PAS ÉDITER SUR L'HÔTE.
#
# Usage : btcpay-metrics.sh <instance> <base_url> [<conteneur phoenixd>]
#
# AUCUNE ligne `# HELP` / `# TYPE` : deux instances tournent sur la même machine,
# donc derrière le MÊME svcprobe, et deux collecteurs émettraient chacun les
# leurs. Une seconde ligne HELP pour un même nom fait rejeter TOUT le scrape par
# Prometheus — la panne d'une métrique masquerait alors celles de tous les
# services de l'hôte. Séries « untyped », distinguées par `btcpay_instance`.
#
# Jamais de solde ni de montant ici : ce qui sort de cette machine vers la
# supervision ne doit rien dire de la trésorerie.

set -uo pipefail

INSTANCE="${1:?instance}"
BASE="${2:?base url}"
PHOENIXD="${3:-}"
LBL="btcpay_instance=\"${INSTANCE}\""

SYNCED=0
BODY=$(curl -sS -m 10 "${BASE}/api/v1/health" 2>/dev/null) && \
  printf '%s' "${BODY}" | jq -e '.synchronized == true' >/dev/null 2>&1 && SYNCED=1
echo "btcpay_synchronized{${LBL}} ${SYNCED}"

if [ -n "${PHOENIXD}" ]; then
  LN_UP=0
  CHANNELS=0
  # Mot de passe HTTP passé par FICHIER (secret Compose monté dans le conteneur,
  # comme phoenix-cli.sh amont) : jamais sa valeur en argument, lisible par `ps`.
  if INFO=$(timeout 10 docker exec "${PHOENIXD}" /phoenix/phoenix-cli \
              --http-password-file /run/secrets/phoenixd_password.pwd getinfo 2>/dev/null) \
     && printf '%s' "${INFO}" | jq -e . >/dev/null 2>&1; then
    LN_UP=1
    # `// []` : une réponse JSON d'une autre forme ne doit pas tronquer la ligne
    # (une ligne invalide fait rejeter tout le scrape).
    CHANNELS=$(printf '%s' "${INFO}" | jq '(.channels // []) | length' 2>/dev/null)
    [ -n "${CHANNELS}" ] || CHANNELS=0
  fi
  echo "btcpay_lightning_up{${LBL}} ${LN_UP}"
  echo "btcpay_lightning_channels{${LBL}} ${CHANNELS}"
fi
