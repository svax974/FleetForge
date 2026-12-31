#!/usr/bin/env python3
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
"""Le site public répond-il, et sert-il ce qui a été construit ?

    website-metrics.py <empreintes> [<nom> <adresse | -> <hôte> <chemin>]…     métriques pour svcprobe (website-monitoring)
    website-metrics.py --all <empreintes> <hôte> [--fresh-dns]                 chaque fichier publié ; code 1 au moindre écart

`-` : l'adresse que donne le DNS. Une page lue par ce biais est aussi comparée aux empreintes déposées à la publication : le site
est hébergé hors du parc, c'est de l'extérieur que se voit une altération. Les lectures partent ENSEMBLE et sont bornées en tout :
leur somme dépasserait le délai du relevé (10 s) quand l'hébergeur ou un proxy ne répond plus.
`--fresh-dns` demande l'adresse au résolveur de Cloudflare, qui voit un changement de DNS sans attendre l'expiration locale.
"""

import concurrent.futures
import hashlib
import http.client
import json
import os
import socket
import ssl
import sys

TIMEOUT = 4
DEADLINE = 5
# Fichiers de configuration de Pages et page d'erreur : publiés, mais pas servis sous leur nom.
NOT_SERVED = {"_headers", "_redirects", "404.html"}
# Certains filtres de Cloudflare refusent une requête sans agent déclaré.
HEADERS = {"User-Agent": "fleetforge-website-check"}


class Pinned(http.client.HTTPSConnection):
    """HTTPS vers une adresse imposée, avec le nom et le certificat de l'hôte."""

    def __init__(self, host: str, address: str) -> None:
        self.tls = ssl.create_default_context()
        super().__init__(host, timeout=TIMEOUT, context=self.tls)
        self.address = address

    def connect(self) -> None:
        raw = socket.create_connection((self.address, self.port), self.timeout)
        self.sock = self.tls.wrap_socket(raw, server_hostname=self.host)


def fetch(host: str, address: str, path: str) -> tuple[int, str]:
    """Rend (code HTTP, empreinte du corps) ; code 0 : pas de réponse."""
    link = Pinned(host, host if address == "-" else address)
    try:
        link.request("GET", path, headers=HEADERS)
        answer = link.getresponse()
        return answer.status, hashlib.sha256(answer.read()).hexdigest()
    except (OSError, http.client.HTTPException):
        return 0, ""
    finally:
        link.close()


def read_manifest(path: str) -> tuple[str, dict[str, str]]:
    """Rend (version, {chemin servi: empreinte}). La version est l'empreinte de la liste, comme dans pack.py."""
    try:
        with open(path, "rb") as source:
            raw = source.read()
    except OSError:
        return "inconnue", {}
    served = {}
    for line in raw.decode().splitlines():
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


def cloudflare_address(host: str) -> str:
    link = http.client.HTTPSConnection("cloudflare-dns.com", timeout=TIMEOUT)
    try:
        link.request("GET", f"/dns-query?name={host}&type=A", headers={**HEADERS, "Accept": "application/dns-json"})
        answers = json.load(link.getresponse()).get("Answer", [])
    finally:
        link.close()
    return next(item["data"] for item in answers if item["type"] == 1)


def check_all(manifest: str, host: str, fresh_dns: bool) -> int:
    _release, served = read_manifest(manifest)
    try:
        address = cloudflare_address(host) if fresh_dns else "-"
    except (OSError, ValueError, StopIteration, http.client.HTTPException):
        print(f"{host} : aucune adresse")
        return 1
    with concurrent.futures.ThreadPoolExecutor(12) as pool:
        answers = list(pool.map(lambda path: fetch(host, address, path), served))
    wrong = [f"{path} : " + ("différent de ce qui a été construit" if status == 200 else f"code {status}")
             for (path, expected), (status, digest) in zip(served.items(), answers) if (status, digest) != (200, expected)]
    print("\n".join(wrong) or f"{len(served)} fichiers identiques sur {host}")
    return 1 if wrong or not served else 0


def metrics(manifest: str, args: list[str]) -> None:
    release, served = read_manifest(manifest)
    probes = [args[i:i + 4] for i in range(0, len(args) - 3, 4)]
    pool = concurrent.futures.ThreadPoolExecutor(max(len(probes), 1))
    jobs = [pool.submit(fetch, host, address, path) for _name, address, host, path in probes]
    concurrent.futures.wait(jobs, timeout=DEADLINE)

    print("# HELP website_release_info Version du site attendue par cette machine.")
    print("# TYPE website_release_info gauge")
    print(f'website_release_info{{release="{release}"}} 1')
    for (name, address, _host, path), job in zip(probes, jobs):
        status, digest = job.result() if job.done() else (0, "")
        name = name.replace("\\", "").replace('"', "")
        print(f'service_check_up{{service="website",check="{name}"}} {int(200 <= status < 400)}')
        if address == "-" and status == 200 and path in served:
            print(f'service_check_up{{service="website",check="contenu de {path}"}} {int(digest == served[path])}')
    sys.stdout.flush()
    # Une lecture encore en cours ne doit pas retenir le relevé.
    os._exit(0)


if __name__ == "__main__":
    if sys.argv[1] == "--all":
        sys.exit(check_all(sys.argv[2], sys.argv[3], "--fresh-dns" in sys.argv[4:]))
    metrics(sys.argv[1], sys.argv[2:])
