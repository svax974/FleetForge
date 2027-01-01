#!/bin/bash
# `conteneur <nom>` pour chaque conteneur démarré (hors `docker run --rm`), `echec <unité>` pour chaque unité en échec.
set -u
systemctl list-units --failed --plain --no-legend | awk '{print "echec " $1}'
if command -v docker >/dev/null 2>&1; then
  docker ps -q | xargs -r docker inspect -f '{{if not .HostConfig.AutoRemove}}conteneur {{slice .Name 1}}{{end}}' | grep . || true
fi
