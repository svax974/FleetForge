#!/usr/bin/env python3
#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""Page des applications : une entrée `disabled: true` n'est pas listée. La tâche du rôle, jouée en local sur un inventaire fictif.
    python3 -I Ansible/scripts/test_apps_index_disabled.py -v
"""
import base64
import json
import os
import shutil
import subprocess
import tempfile
import unittest

import yaml

PAGE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "playbooks", "roles", "apps-index", "tasks", "page.yml")
TASK = "Work out the entries of the page"


@unittest.skipUnless(shutil.which("ansible-playbook"), "ansible-playbook absent")
class DisabledEntryTests(unittest.TestCase):
    def test_only_the_disabled_entry_is_left_out(self) -> None:
        with open(PAGE, encoding="utf-8") as handle:
            task = next(t for t in yaml.safe_load(handle) if t["name"] == TASK)
        hosts = {"on": {}, "off": {"disabled": True}, "off-text": {"disabled": "true"}, "back": {"disabled": False}}
        for name, extra in hosts.items():
            extra["proxy_hostname"] = f"{name}.example.org"
        # Sans nom public propre, une entrée prend celui du parc : la dernière à le porter, ici désactivée, ne cache pas les autres.
        hosts.update({"shared": {}, "shared-off": {"disabled": True}})
        # `gone` : marqueur d'une entrée sortie de l'inventaire, listé comme avant.
        markers = [{"url": f"https://{name}.example.org", "entry": name, "mode": "private"} for name in ["on", "off", "off-text", "back", "gone"]]
        markers.append({"url": "https://front.example.org", "entry": "shared", "mode": "private"})
        contents = {"results": [{"content": base64.b64encode(json.dumps(m).encode()).decode()} for m in markers]}
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "entries.json")
            play = [{"hosts": "localhost", "gather_facts": False, "vars": {"apps_index_contents": contents},
                     "tasks": [task, {"ansible.builtin.copy": {"content": "{{ apps_index_entries | to_json }}", "dest": out}}]}]
            for name, content in (("inventory.yml", {"all": {"hosts": hosts, "vars": {"proxy_hostname": "front.example.org"}}}), ("play.yml", play)):
                with open(os.path.join(tmp, name), "w", encoding="utf-8") as handle:
                    yaml.safe_dump(content, handle)
            done = subprocess.run(["ansible-playbook", "-i", os.path.join(tmp, "inventory.yml"), "-c", "local", os.path.join(tmp, "play.yml")],
                                  capture_output=True, text=True, timeout=120, cwd=tmp)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            with open(out, encoding="utf-8") as handle:
                self.assertEqual(sorted(e["url"].split("/")[2].split(".")[0] for e in json.load(handle)), ["back", "front", "gone", "on"])


if __name__ == "__main__":
    unittest.main()
