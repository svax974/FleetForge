#!/usr/bin/env python3
"""Supprime les images Docker sans conteneur créées il y a plus de N jours, sauf celles étiquetées `previous`
(retour arrière des applications en service). Jamais de `--force` : Docker refuse tout ce qui sert encore.

Usage : docker-images-prune.py <jours> [--dry-run]
"""
import re
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone

KEPT_TAG = "previous"


def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True)


def output(*args):
    done = docker(*args)
    if done.returncode:
        raise RuntimeError(f"docker {args[0]} : {done.stderr.strip()[:200]}")
    return [line for line in done.stdout.splitlines() if line]


def images_in_use():
    containers = output("ps", "-aq")
    if not containers:
        return set()
    # Un conteneur éphémère peut disparaître entre les deux appels : les autres sont quand même lus, et `rmi`
    # sans `--force` refuse de toute façon l'image d'un conteneur.
    return set(docker("inspect", "-f", "{{.Image}}", *containers).stdout.split())


def created(ids):
    """{identifiant : date de création} ; une image sans date ou disparue entre-temps est absente."""
    if not ids:
        return {}
    dates = {}
    for line in docker("image", "inspect", "-f", "{{.Id}} {{.Created}}", *ids).stdout.splitlines():
        ident, _, stamp = line.partition(" ")
        if stamp:
            dates[ident] = datetime.fromisoformat(re.sub(r"\.\d+", "", stamp).replace("Z", "+00:00"))
    return dates


def plan(days, now=None):
    """{identifiant : références à retirer} des images à supprimer."""
    rows = [line.split(" ") for line in output("images", "--no-trunc", "--format", "{{.ID}} {{.Repository}} {{.Tag}}")]
    kept = images_in_use() | {ident for ident, _, tag in rows if tag == KEPT_TAG}
    candidates = {}
    for ident, repo, tag in rows:
        if ident not in kept:
            candidates.setdefault(ident, set()).add(ident if "<none>" in (repo, tag) else f"{repo}:{tag}")
    dates = created(sorted(candidates))
    limit = (now or datetime.now(timezone.utc)) - timedelta(days=days)
    return {ident: sorted(refs) for ident, refs in candidates.items() if ident in dates and dates[ident] < limit}


def prune(days, dry_run=False):
    before = shutil.disk_usage("/").free
    targets = plan(days)
    refs = [ref for group in targets.values() for ref in group]
    if dry_run:
        print("\n".join(refs + [f"essai : {len(targets)} image(s) seraient supprimées, rien n'est touché"]))
        return
    refused = sum(1 for ref in refs if docker("rmi", ref).returncode)
    gained = (shutil.disk_usage("/").free - before) / 1e9
    print(f"images visées : {len(targets)} ; références retirées : {len(refs) - refused}, refusées : {refused} ; "
          f"place gagnée : {gained:.1f} Go")


def main(argv):
    if not argv or not re.fullmatch(r"[1-9]\d*", argv[0]) or argv[1:] not in ([], ["--dry-run"]):
        print("usage: docker-images-prune.py <jours> [--dry-run]", file=sys.stderr)
        return 2
    try:
        prune(int(argv[0]), dry_run=len(argv) > 1)
    except RuntimeError as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
