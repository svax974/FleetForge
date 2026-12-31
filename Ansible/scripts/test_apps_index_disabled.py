#!/usr/bin/env python3
#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""Page des applications : actives avec un lien, désactivées à part et sans lien. Tâche et gabarit du rôle, en local, inventaire fictif.
    python3 -I Ansible/scripts/test_apps_index_disabled.py -v
"""
import base64
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

import yaml

ROLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "playbooks", "roles", "apps-index")
TASK = "Work out the entries of the page"
FRONT = "proxy.example.org"
HOSTS = {
    "on": {"proxy_hostname": "on.example.org", "access_mode": "public"},
    "renamed": {"proxy_hostname": "old.example.org", "access_mode": "private", "webapp_project": "nouveau"},
    "own-name": {"hostname": "own.example.org"},                                            # hérite du front commun, sans mode déclaré
    "off": {"proxy_hostname": "off.example.org", "access_mode": "private", "disabled": True},  # inscrite, puis désactivée
    "off-text": {"hostname": "bridge.example.org", "app_port": 5005, "disabled": "true"},      # jamais inscrite
    "machine": {"hostname": "machine.example.org", "disabled": True},                          # une machine, pas une application
}
MARKERS = [("on", "on.example.org", "public"), ("before", "old.example.org", "private"), ("own-name", FRONT, "private"),
           ("off", "off.example.org", "private"), ("gone", "gone.example.org", "private")]


@unittest.skipUnless(shutil.which("ansible-playbook"), "ansible-playbook absent")
class ApplicationsPageTests(unittest.TestCase):
    def render(self, hosts: dict[str, dict[str, object]]) -> str:
        with open(os.path.join(ROLE, "tasks", "page.yml"), encoding="utf-8") as handle:
            task = next(t for t in yaml.safe_load(handle) if t["name"] == TASK)
        contents = {"results": [{"content": base64.b64encode(json.dumps({"entry": e, "url": f"https://{h}", "mode": m}).encode()).decode()}
                                for e, h, m in MARKERS]}
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "index.html")
            play = [{"hosts": "localhost", "gather_facts": False,
                     "vars": {"apps_index_contents": contents, "apps_index_title": "T", "apps_index_subtitle": "S"},
                     "tasks": [task, {"ansible.builtin.template": {"src": os.path.join(ROLE, "templates", "index.html.j2"), "dest": out}}]}]
            inventory = {"all": {"hosts": hosts, "vars": {"proxy_hostname": "proxy.{{ domain_name }}", "domain_name": "example.org"}}}
            for name, content in (("inventory.yml", inventory), ("play.yml", play)):
                with open(os.path.join(tmp, name), "w", encoding="utf-8") as handle:
                    yaml.safe_dump(content, handle, sort_keys=False)
            done = subprocess.run(["ansible-playbook", "-i", os.path.join(tmp, "inventory.yml"), "-c", "local", os.path.join(tmp, "play.yml")],
                                  capture_output=True, text=True, timeout=120, cwd=tmp)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            with open(out, encoding="utf-8") as handle:
                return handle.read()

    def test_active_applications_are_links_and_disabled_ones_are_not(self) -> None:
        active, off = self.render(HOSTS).split("<h2>Désactivées</h2>")
        cards = re.findall(r'<a class="card" href="https://([^"]+)".*?name">([^<]+)<.*?</a>', active, re.S)
        self.assertEqual(cards, [("gone.example.org", "gone"), ("old.example.org", "nouveau"), ("on.example.org", "on"),
                                 ("own.example.org", "own-name")])
        self.assertEqual(re.findall(r'name">([^<]+)</span>\s*<span class="host">([^<]+)<', off),
                         [("off", "off.example.org"), ("off-text", "bridge.example.org")])
        self.assertNotIn("href", off)
        self.assertNotIn("machine", active + off)
        self.assertNotIn(FRONT, active + off)
        # Un mode n'est affiché que déclaré : own-name n'en a pas.
        self.assertEqual(re.findall(r'class="badge ([a-z]+)"', active), ["private", "private", "public"])

    def test_no_section_without_a_disabled_application(self) -> None:
        self.assertNotIn("Désactivées", self.render({name: v for name, v in HOSTS.items() if not name.startswith("off")}))


if __name__ == "__main__":
    unittest.main()
