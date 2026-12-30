#!/usr/bin/env python3
#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""Réécrit les chemins d'un état OpenClaw COPIÉ d'un compte vers un autre.

    rehome_state.py <ancien home> <nouveau home> <dossier>

Fichiers texte, cibles des liens symboliques et valeurs TEXT des bases SQLite. Ni
`node_modules` ni les dépôts clonés (leurs chemins sont du contenu) ne sont touchés.
Sort en 1 si une valeur n'a pas pu être réécrite.
"""

import os
import re
import sqlite3
import sys

SKIP_DIRS = {"node_modules", ".git", "FleetForge"}
SQLITE_MAGIC = b"SQLite format 3\x00"


def rehome_database(path, old, new, pattern):
    """Rend (nombre de valeurs réécrites, échecs)."""
    connection = sqlite3.connect(path)
    connection.create_function("rehome", 1, lambda value: pattern.sub(new, value))
    changed, failures = 0, []
    tables = [row[0] for row in connection.execute("select name from sqlite_master where type='table'")]
    for table in tables:
        try:
            columns = [row[1] for row in connection.execute(f'pragma table_info("{table}")')]
            for column in columns:
                cursor = connection.execute(
                    f'update "{table}" set "{column}" = rehome("{column}") '
                    f"where typeof(\"{column}\") = 'text' and instr(\"{column}\", ?) > 0", (old,))
                changed += cursor.rowcount
        except sqlite3.Error as error:
            # Tables virtuelles d'une extension absente d'ici (vecteurs) : elles ne portent aucun chemin.
            if "no such module" not in str(error):
                failures.append(f"{path}: {table}: {error}")
    connection.commit()
    connection.close()
    return changed, failures


def rehome_tree(root, old, new):
    old, new = old.rstrip("/"), new.rstrip("/")
    # `/home/srvc` suivi d'autre chose qu'un caractère de nom : ni `/home/srvcx`, ni `/home/srvc-old`.
    pattern = re.compile(re.escape(old) + r"(?![A-Za-z0-9_-])")
    raw = re.compile(pattern.pattern.encode())
    counts = {"files": 0, "links": 0, "values": 0}
    failures = []
    for folder, directories, files in os.walk(root):
        directories[:] = [name for name in directories if name not in SKIP_DIRS]
        for name in directories + files:
            path = os.path.join(folder, name)
            if os.path.islink(path):
                target = os.readlink(path)
                if pattern.match(target):
                    os.remove(path)
                    os.symlink(pattern.sub(new, target, count=1), path)
                    counts["links"] += 1
                continue
            if not os.path.isfile(path) or path.endswith(("-wal", "-shm")):
                continue
            with open(path, "rb") as handle:
                head = handle.read(len(SQLITE_MAGIC))
                if head == SQLITE_MAGIC:
                    changed, failed = rehome_database(path, old, new, pattern)
                    counts["values"] += changed
                    failures += failed
                    continue
                data = head + handle.read()
            if b"\x00" in data or not raw.search(data):
                continue
            with open(path, "wb") as handle:
                handle.write(raw.sub(new.encode(), data))
            counts["files"] += 1
    return counts, failures


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: rehome_state.py <old home> <new home> <directory>")
    result, problems = rehome_tree(sys.argv[3], sys.argv[1], sys.argv[2])
    print(f"rewritten: {result['files']} files, {result['links']} links, {result['values']} database values")
    for problem in problems:
        print(f"FAILED {problem}", file=sys.stderr)
    sys.exit(1 if problems else 0)
