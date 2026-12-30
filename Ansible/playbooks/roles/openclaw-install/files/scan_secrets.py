#!/usr/bin/env python3
#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""scan_secrets.py <dossier> <home d'administration> — l'état à remettre à OpenClaw porte-t-il un secret de ce compte ?

Cherche le mot de passe du coffre et le corps des clés privées SSH (sauf `id_openclaw`, la sienne) dans les fichiers
et les bases SQLite du dossier : une transcription ou une mémoire peut en avoir gardé une copie. N'affiche jamais un
secret, seulement des chemins. Sort en 1 s'il en trouve un, en 2 s'il n'a rien pu vérifier.
"""

import os
import sqlite3
import sys

SKIP_DIRS = {"node_modules"}
SQLITE_MAGIC = b"SQLite format 3\x00"
CHUNK = 8 * 1024 * 1024
MINIMUM = 8


def key_needles(data):
    """Lignes d'une clé privée. La première est un en-tête commun à toutes les clés : ignorée."""
    body, inside = [], False
    for line in data.splitlines():
        if line.startswith(b"-----BEGIN") and b"PRIVATE KEY" in line:
            inside = True
        elif line.startswith(b"-----END"):
            inside = False
        elif inside:
            body.append(line.strip())
    return [line for line in body[1:] if len(line) >= 32]


def needles_of(home):
    """Rend (motifs, nombre de secrets). Un secret illisible ou sans motif est une erreur, pas un oubli."""
    needles, secrets = [], 0
    vault = os.path.join(home, ".config", "fleetforge", "vault-pass")
    if os.path.isfile(vault):
        with open(vault, "rb") as handle:
            value = handle.read().strip()
        if len(value) < MINIMUM:
            raise ValueError("mot de passe du coffre trop court pour être cherché")
        needles.append(value)
        secrets += 1
    keys = os.path.join(home, ".ssh")
    for name in sorted(os.listdir(keys)) if os.path.isdir(keys) else []:
        path = os.path.join(keys, name)
        if name == "id_openclaw" or not os.path.isfile(path):
            continue
        with open(path, "rb") as handle:
            data = handle.read()
        if b"PRIVATE KEY-----" not in data:
            continue
        found = key_needles(data)
        if not found:
            raise ValueError(f"clé privée illisible : {name}")
        needles += found
        secrets += 1
    return needles, secrets


def in_stream(path, needles):
    overlap = max(map(len, needles)) - 1
    tail = b""
    with open(path, "rb") as handle:
        while chunk := handle.read(CHUNK):
            data = tail + chunk
            if any(needle in data for needle in needles):
                return True
            tail = data[-overlap:]
    return False


def in_database(path, needles):
    """Une valeur longue est découpée en pages dans le fichier : on relit aussi les valeurs."""
    connection = sqlite3.connect(path)
    connection.text_factory = bytes
    try:
        for (table,) in connection.execute("select name from sqlite_master where type='table'").fetchall():
            name = table.decode().replace('"', '""')
            try:
                for row in connection.execute(f'select * from "{name}"'):
                    if any(isinstance(value, bytes) and needle in value for value in row for needle in needles):
                        return True
            except sqlite3.Error as error:
                if "no such module" not in str(error):  # tables virtuelles d'une extension absente d'ici
                    raise
        return False
    finally:
        connection.close()


def scan(root, needles):
    """Rend les chemins, relatifs à `root`, des fichiers qui portent un motif."""
    hits = []
    for folder, directories, files in os.walk(root):
        directories[:] = [name for name in directories if name not in SKIP_DIRS]
        for name in files:
            path = os.path.join(folder, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            with open(path, "rb") as handle:
                is_database = handle.read(len(SQLITE_MAGIC)) == SQLITE_MAGIC
            if in_stream(path, needles) or (is_database and in_database(path, needles)):
                hits.append(os.path.relpath(path, root))
    return sorted(hits)


def main(arguments):
    if len(arguments) != 2 or not os.path.isdir(arguments[0]):
        print("usage: scan_secrets.py <directory> <admin home>", file=sys.stderr)
        return 2
    try:
        needles, secrets = needles_of(arguments[1])
    except (OSError, ValueError) as error:
        print(f"nothing verified: {error}", file=sys.stderr)
        return 2
    if not needles:
        print("nothing verified: no secret found to look for", file=sys.stderr)
        return 2
    hits = scan(arguments[0], needles)
    print(f"searched {secrets} secret(s), {len(hits)} file(s) carry one")
    for hit in hits:
        print(f"SECRET IN {hit}")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
