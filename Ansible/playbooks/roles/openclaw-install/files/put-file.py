#!/usr/bin/env python3
#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""put-file.py <destination> <mode octal> — écrit l'entrée standard dans le fichier.

Lancé PAR le compte d'OpenClaw (voir `openclaw_as_user`). Remplacement atomique ;
affiche `changed` seulement si le contenu ou le mode changent.
"""

import os
import sys
import tempfile


def put(destination, mode, data):
    try:
        with open(destination, "rb") as handle:
            if handle.read() == data and (os.fstat(handle.fileno()).st_mode & 0o7777) == mode:
                return False
    except FileNotFoundError:
        pass
    descriptor, temporary = tempfile.mkstemp(dir=os.path.dirname(destination) or ".")
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
    os.chmod(temporary, mode)
    os.replace(temporary, destination)
    return True


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: put-file.py <destination> <octal mode>")
    if put(sys.argv[1], int(sys.argv[2], 8), sys.stdin.buffer.read()):
        print("changed")
