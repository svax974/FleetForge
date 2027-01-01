#!/usr/bin/env python3
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
"""Empaquette un site statique : archive, empreintes et identifiant de version.

    pack.py <dossier dist> <dossier de sortie>

Écrit `site.tar.gz` et `manifest.sha256` (une ligne « empreinte  chemin » par fichier), la même liste dans le site sous `pages.sha256` (lue par
les sondes de website-monitoring), et imprime l'identifiant : le même contenu donne le même
identifiant sur tout poste, donc un déploiement sans changement ne crée pas de version. Refuse tout ce qui n'est pas un
fichier ordinaire (un lien symbolique livrerait un fichier du poste) et tout nom hors d'un alphabet simple.

`deploy.sh` du projet du site publie sans FleetForge : son `scripts/release.mjs` écrit la même liste, changer les deux ensemble.
L'archive est la copie de secours gardée sur le poste (restore-website.yml), les empreintes servent à vérifier ce que l'hébergeur sert.
"""

import gzip
import hashlib
import pathlib
import re
import sys
import tarfile
import time

SAFE_NAME = re.compile(r"[A-Za-z0-9._/@-]+")
IGNORED = {".DS_Store"}
LIST = "pages.sha256"
# Cloudflare retire ces marqueurs en servant la page : l'empreinte est celle de la page sans eux (de même dans website-metrics.py).
MARKERS = (b"<!--email_off-->", b"<!--/email_off-->")


def digest(content: bytes) -> str:
    for marker in MARKERS:
        content = content.replace(marker, b"")
    return hashlib.sha256(content).hexdigest()


def main() -> int:
    dist, out = pathlib.Path(sys.argv[1]).resolve(), pathlib.Path(sys.argv[2]).resolve()
    entries = []
    for path in sorted(dist.rglob("*"), key=lambda item: item.relative_to(dist).as_posix()):
        name = path.relative_to(dist).as_posix()
        if path.name in IGNORED or name == LIST:
            continue
        if path.is_symlink() or not (path.is_file() or path.is_dir()) or not SAFE_NAME.fullmatch(name):
            print(f"refusé : {name}", file=sys.stderr)
            return 1
        entries.append((name, path))

    lines = [f"{digest(path.read_bytes())}  {name}" for name, path in entries if path.is_file()]
    if "index.html" not in {name for name, _path in entries}:
        print("refusé : pas d'index.html", file=sys.stderr)
        return 1
    manifest = "\n".join(lines) + "\n"
    (dist / LIST).unlink(missing_ok=True)
    (dist / LIST).write_text(manifest)
    entries.append((LIST, dist / LIST))

    out.mkdir(parents=True, exist_ok=True)
    packed_at = int(time.time())
    (out / "manifest.sha256").write_text(manifest)
    with open(out / "site.tar.gz", "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, filename="") as packed:
        with tarfile.open(fileobj=packed, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name, path in entries:
                info = tarfile.TarInfo(name)
                info.mtime = packed_at
                info.mode = 0o755 if path.is_dir() else 0o644
                if path.is_dir():
                    info.type = tarfile.DIRTYPE
                    tar.addfile(info)
                    continue
                info.size = path.stat().st_size
                with open(path, "rb") as content:
                    tar.addfile(info, content)

    print(hashlib.sha256(manifest.encode()).hexdigest()[:16])
    return 0


if __name__ == "__main__":
    sys.exit(main())
