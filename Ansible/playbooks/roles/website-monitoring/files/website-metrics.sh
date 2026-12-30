#!/usr/bin/env bash
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
# Collecteur du site public pour svcprobe — déployé par `website-monitoring` : la version que sert ce proxy.
#
#   website-metrics.sh <racine du site>
#
# L'intégrité des fichiers servis n'est pas ici : c'est un constat de la veille d'intrusion (intrusion-watch).
set -uo pipefail

RELEASE="$(basename "$(readlink "${1:?racine manquante}/current" 2>/dev/null)" 2>/dev/null)"
case "${RELEASE}" in
  "" | *[!0-9a-f]*) RELEASE="inconnue" ;;
esac

printf '# HELP website_release_info Version servie par ce proxy.\n'
printf '# TYPE website_release_info gauge\nwebsite_release_info{release="%s"} 1\n' "${RELEASE}"
