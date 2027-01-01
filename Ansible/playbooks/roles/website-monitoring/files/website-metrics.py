#!/usr/bin/env python3
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
"""Le site public répond-il, et sert-il ce qui a été construit ?

    website-metrics.py <hôte du site> [<nom> <adresse | -> <hôte> <chemin>]…   métriques pour svcprobe (website-monitoring)
    website-metrics.py --all <empreintes> <hôte> [<autre hôte>]                chaque fichier publié ; code 1 au moindre écart

`-` : l'adresse que donne le DNS. Une page lue par ce biais est aussi comparée à `/pages.sha256`, la liste d'empreintes publiée AVEC le
site : n'importe quel poste peut ainsi publier sans rien déposer ici. Se voient une publication incomplète et une page réécrite en
route, pas une altération faite depuis le compte Cloudflare, qui peut réécrire la liste. Les lectures partent ENSEMBLE et sont bornées en tout :
leur somme dépasserait le délai du relevé (10 s) quand l'hébergeur ou un proxy ne répond plus.
`<autre hôte>` : lire <hôte> à l'adresse de cet autre nom. Toute adresse de Cloudflare sert tous ses noms : un nom que l'on vient de
déplacer se vérifie donc aussitôt, sans dépendre des résolveurs, qui gardent l'ancienne réponse plusieurs minutes.
"""

import concurrent.futures
import hashlib
import http.client
import os
import re
import socket
import ssl
import sys

TIMEOUT = 4
DEADLINE = 5
# Fichiers de configuration de Pages et page d'erreur : publiés, mais pas servis sous leur nom.
NOT_SERVED = {"_headers", "_redirects", "404.html"}
# Liste d'empreintes publiée avec le site (écrite par pack.py, ou par scripts/release.mjs du projet du site).
LIST_PATH = "/pages.sha256"
LIST_LINE = re.compile(r"[0-9a-f]{64}  [^ ]+")
# Certains filtres de Cloudflare refusent une requête sans agent déclaré.
HEADERS = {"User-Agent": "fleetforge-website-check"}
# Cloudflare les retire en servant la page : l'empreinte est celle de la page sans eux (de même dans pack.py).
MARKERS = (b"<!--email_off-->", b"<!--/email_off-->")


class Pinned(http.client.HTTPSConnection):
    """HTTPS vers une adresse imposée, avec le nom et le certificat de l'hôte."""

    def __init__(self, host: str, address: str) -> None:
        self.tls = ssl.create_default_context()
        super().__init__(host, timeout=TIMEOUT, context=self.tls)
        self.address = address

    def connect(self) -> None:
        raw = socket.create_connection((self.address, self.port), self.timeout)
        self.sock = self.tls.wrap_socket(raw, server_hostname=self.host)


def read(host: str, address: str, path: str) -> tuple[int, bytes]:
    """Rend (code HTTP, corps) ; code 0 : pas de réponse."""
    link = Pinned(host, host if address == "-" else address)
    try:
        link.request("GET", path, headers=HEADERS)
        answer = link.getresponse()
        body = answer.read()
        return answer.status, body
    except (OSError, http.client.HTTPException):
        return 0, b""
    finally:
        link.close()


def fetch(host: str, address: str, path: str) -> tuple[int, str]:
    """Rend (code HTTP, empreinte du corps sans les marqueurs)."""
    status, body = read(host, address, path)
    for marker in MARKERS:
        body = body.replace(marker, b"")
    return status, hashlib.sha256(body).hexdigest()


def parse_list(raw: bytes) -> tuple[str, dict[str, str]]:
    """Rend (version, {chemin servi: empreinte}) ; rien si ce n'est pas une liste. La version est l'empreinte de la liste, comme dans pack.py."""
    lines = raw.decode(errors="replace").splitlines()
    if not lines or not all(LIST_LINE.fullmatch(line) for line in lines):
        return "inconnue", {}
    served = {}
    for line in lines:
        digest, name = line.split("  ", 1)
        if name in NOT_SERVED:
            continue
        # Pages sert `a/index.html` sous `/a/` et `a/b.html` sous `/a/b`.
        folder, _, last = name.rpartition("/")
        if last == "index.html":
            name = f"{folder}/" if folder else ""
        elif name.endswith(".html"):
            name = name[:-5]
        served["/" + name] = digest
    return hashlib.sha256(raw).hexdigest()[:16], served


def check_all(manifest: str, host: str, address: str) -> int:
    try:
        with open(manifest, "rb") as source:
            _release, served = parse_list(source.read())
    except OSError:
        served = {}
    with concurrent.futures.ThreadPoolExecutor(12) as pool:
        answers = list(pool.map(lambda path: fetch(host, address, path), served))
    wrong = [f"{path} : " + ("différent de ce qui a été construit" if status == 200 else f"code {status}")
             for (path, expected), (status, digest) in zip(served.items(), answers) if (status, digest) != (200, expected)]
    print("\n".join(wrong) or f"{len(served)} fichiers identiques sur {host}")
    return 1 if wrong or not served else 0


def metrics(site: str, args: list[str]) -> None:
    probes = [args[i:i + 4] for i in range(0, len(args) - 3, 4)]
    pool = concurrent.futures.ThreadPoolExecutor(len(probes) + 1)
    listing = pool.submit(read, site, "-", LIST_PATH)
    jobs = [pool.submit(fetch, host, address, path) for _name, address, host, path in probes]
    concurrent.futures.wait([listing, *jobs], timeout=DEADLINE)
    status, raw = listing.result() if listing.done() else (0, b"")
    release, served = parse_list(raw if status == 200 else b"")

    print("# HELP website_release_info Version du site que lit cette machine.")
    print("# TYPE website_release_info gauge")
    print(f'website_release_info{{release="{release}"}} 1')
    # Sans elle, plus rien n'est comparé : cette absence doit se voir.
    print(f'service_check_up{{service="website",check="empreintes publiées"}} {int(bool(served))}')
    for (name, address, _host, path), job in zip(probes, jobs):
        status, digest = job.result() if job.done() else (0, "")
        name = name.replace("\\", "").replace('"', "")
        print(f'service_check_up{{service="website",check="{name}"}} {int(200 <= status < 400)}')
        if address == "-" and status == 200 and served:
            print(f'service_check_up{{service="website",check="contenu de {path}"}} {int(digest == served.get(path))}')
    sys.stdout.flush()
    # Une lecture encore en cours ne doit pas retenir le relevé.
    os._exit(0)


if __name__ == "__main__":
    if sys.argv[1] == "--all":
        sys.exit(check_all(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else "-"))
    metrics(sys.argv[1], sys.argv[2:])
