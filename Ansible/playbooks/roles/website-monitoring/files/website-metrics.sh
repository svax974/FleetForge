#!/usr/bin/env bash
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
# Collecteur du site public pour svcprobe — déployé par `website-monitoring` : la version que sert ce proxy, et une sonde
# par page ou par chemin d'accès.
#
#   website-metrics.sh <racine du site> [<nom> <adresse | -> <hôte> <chemin>]…
#
# `-` : l'adresse que donne le DNS. Les sondes partent ENSEMBLE, et non une à une comme les `extra_checks` de svcprobe : la durée
# est celle de la plus lente, pas leur somme, qui dépasserait le délai du relevé (10 s) sur une petite machine ou un proxy éteint.
# L'intégrité des fichiers servis n'est pas ici : c'est un constat de la veille d'intrusion (intrusion-watch).
set -uo pipefail

RELEASE="$(basename "$(readlink "${1:?racine manquante}/current" 2>/dev/null)" 2>/dev/null)"
case "${RELEASE}" in
  "" | *[!0-9a-f]*) RELEASE="inconnue" ;;
esac
shift

printf '# HELP website_release_info Version servie par ce proxy.\n'
printf '# TYPE website_release_info gauge\nwebsite_release_info{release="%s"} 1\n' "${RELEASE}"

probe() {
  local name="${1//[\"\\]/}" up=0 at=()
  [ "$2" = "-" ] || at=(--resolve "$3:443:$2")
  curl -fsS -m 4 -o /dev/null ${at[@]+"${at[@]}"} "https://$3$4" 2>/dev/null && up=1
  printf 'service_check_up{service="website",check="%s"} %s\n' "${name}" "${up}"
}

while [ "$#" -ge 4 ]; do
  probe "$1" "$2" "$3" "$4" &
  shift 4
done
wait
