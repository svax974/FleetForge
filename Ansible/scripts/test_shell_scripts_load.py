#!/usr/bin/env python3
#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""Every free-form `shell`/`command` of the playbooks must be readable by Ansible.

Ansible splits the text into arguments before it runs the task: an apostrophe left open, even in a comment of the script, fails
with « Error loading tasks ». A file reached by `include_role` or `include_tasks` is only read when the play gets there, so
`--syntax-check` sees nothing. Needs the Python of Ansible (PyYAML and ansible-core).
"""
import pathlib
import sys
import unittest

import yaml
from ansible.errors import AnsibleError
from ansible.parsing.splitter import split_args

PLAYBOOKS = pathlib.Path(__file__).resolve().parent.parent / "playbooks"
MODULES = {prefix + name for prefix in ("", "ansible.builtin.", "ansible.legacy.") for name in ("shell", "command", "raw", "script")}


class Loader(yaml.SafeLoader):
    """Accepts the tags of Ansible (`!vault`, `!unsafe`), whose value does not matter here."""


Loader.add_multi_constructor("!", lambda loader, suffix, node: "")


def scripts(node):
    """Every free-form script of a parsed file, at any depth (blocks, handlers, plays)."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key in MODULES and isinstance(value, str):
                yield node.get("name", "?"), value
            else:
                yield from scripts(value)
    elif isinstance(node, list):
        for item in node:
            yield from scripts(item)


def unreadable(text):
    try:
        split_args(text)
    except AnsibleError as error:
        return str(error).splitlines()[0]
    return None


class ShellScriptsLoad(unittest.TestCase):
    def test_every_script_is_readable(self):
        found, seen = [], 0
        for path in sorted(PLAYBOOKS.rglob("*.yml")):
            if "group_vars" in path.parts or "templates" in path.parts or "files" in path.parts:
                continue
            for document in yaml.load_all(path.read_text(encoding="utf-8"), Loader):
                for name, text in scripts(document):
                    seen += 1
                    if unreadable(text):
                        found.append(f"{path.relative_to(PLAYBOOKS)}: {name}")
        self.assertGreater(seen, 100, "the walk found almost no script: it no longer reads the roles")
        self.assertEqual(found, [], "scripts Ansible cannot read")

    def test_an_open_apostrophe_in_a_comment_is_seen(self):
        self.assertIsNotNone(unreadable("set -e\n# sur un arrêt raté, l'ancienne unité\ntrue"))
        self.assertIsNone(unreadable("set -e\n# sur un arrêt raté, cette unité\ntrue"))


if __name__ == "__main__":
    sys.exit(unittest.main())
