#!/usr/bin/env bash
# Affiche EN CLAIR un secret du parc, chiffré dans `playbooks/group_vars/<parc>.yml`.
#
#   ./vault-show.sh <parc> <variable>
#   ./vault-show.sh web3c ff_web_password
#   ./vault-show.sh web3c ff_web_password | pbcopy     # sans l'afficher
#
# Pas par le module `debug` d'Ansible : ansible-core 2.22 y remplace toute valeur
# du vault par $REDACTED$. Le bloc chiffré est donné directement à `ansible-vault`,
# par l'entrée standard.
#
# Le répertoire courant devient `Ansible/` : ansible.cfg (et donc le mot de passe
# du vault) n'est lu que depuis là.
#
# FleetForge — Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
set -euo pipefail

cd "$(dirname "$0")"

usage() { sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; }

case "${1:-}" in -h|--help) usage; exit 0 ;; esac
[ $# -eq 2 ] || { usage >&2; exit 2; }
parc="$1"; name="$2"

# Les deux arguments entrent dans un chemin et dans un motif : grammaire fermée.
[[ "$parc" =~ ^[A-Za-z0-9_-]+$ ]] || { echo "vault-show.sh: nom de parc invalide : $parc" >&2; exit 2; }
[[ "$name" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || { echo "vault-show.sh: nom de variable invalide : $name" >&2; exit 2; }

file="playbooks/group_vars/$parc.yml"
[ -f "$file" ] || { echo "vault-show.sh: fichier introuvable : Ansible/$file" >&2; exit 2; }

cipher=$(awk -v key="$name:" '
  $1 == key && /^[^ \t#]/ { found = ($2 == "!vault"); next }
  found && /^[ \t]+[^ \t]/ { gsub(/[ \t\r]/, ""); print; next }
  found { exit }
' "$file")
[ -n "$cipher" ] || { echo "vault-show.sh: « $name » absente de Ansible/$file, ou non chiffrée" >&2; exit 1; }

# `| cat` : vers un terminal, ansible-vault ajoute son propre message à la valeur.
printf '%s\n' "$cipher" | ansible-vault decrypt --output - | cat
# Retour à la ligne pour l'œil seulement : jamais dans un tube ou un fichier.
if [ -t 1 ]; then echo; fi
