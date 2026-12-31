#!/usr/bin/env python3
#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""`alert_disk_free_pct` : les règles disque du rôle, rendues en local sur un inventaire fictif (aucun hôte).
    python3 -I Ansible/scripts/test_alert_disk_overrides.py -v
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

import yaml

ROLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    "playbooks", "roles", "prometheus-alerts-update")
DISK_RULES = ("DiskSpaceLow", "DiskWillFillSoon")


@unittest.skipUnless(shutil.which("ansible-playbook"), "ansible-playbook absent")
class DiskOverrideTests(unittest.TestCase):
    def render(self, **station):
        hosts = {"station": dict({"ansible_host": "203.0.113.10"}, **station), "other": {"ansible_host": "203.0.113.11"}}
        inventory = {"all": {"children": {"parc": {"hosts": hosts}}}}
        play = [{"hosts": "localhost", "gather_facts": False, "vars_files": [os.path.join(ROLE, "defaults", "main.yml")],
                 "vars": {"parc_name": "parc"},
                 "tasks": [
                     {"ansible.builtin.include_tasks": os.path.join(ROLE, "tasks", "disk-overrides.yml")},
                     {"ansible.builtin.copy": {"dest": "{{ out }}", "content":
                      "{{ lookup('ansible.builtin.template', '" + os.path.join(ROLE, "templates", "alerts.yml.j2") + "') }}"}}]}]
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in (("inventory.yml", inventory), ("play.yml", play)):
                with open(os.path.join(tmp, name), "w") as handle:
                    yaml.safe_dump(content, handle)
            out = os.path.join(tmp, "alerts.yml")
            done = subprocess.run(["ansible-playbook", "-i", os.path.join(tmp, "inventory.yml"), "-c", "local",
                                   os.path.join(tmp, "play.yml"), "-e", json.dumps({"out": out, "prom_alert_groups": ["resources"]})],
                                  capture_output=True, text=True, timeout=180, cwd=tmp)
            if done.returncode:
                return done.returncode, done.stdout + done.stderr
            with open(out) as handle:
                rules = [r for g in yaml.safe_load(handle)["groups"] for r in (g.get("rules") or [])]
            return 0, {name: [" ".join(r["expr"].split()) for r in rules if r.get("alert") == name] for name in DISK_RULES}

    def test_without_override_there_is_one_rule_per_alert(self):
        code, rules = self.render()
        self.assertEqual(code, 0, rules)
        for name in DISK_RULES:
            self.assertEqual(len(rules[name]), 1)
            self.assertNotIn("unless", rules[name][0])
            self.assertNotIn("instance=~", rules[name][0])
            self.assertIn("< 8 and", rules[name][0])

    def test_an_override_moves_one_disk_to_its_own_rule(self):
        code, rules = self.render(alert_disk_free_pct={"/mnt": 2})
        self.assertEqual(code, 0, rules)
        for name in DISK_RULES:
            general, own = rules[name]
            self.assertTrue(general.endswith(
                'unless on (instance, mountpoint) node_filesystem_size_bytes{instance=~"station(-[0-9]+)?", mountpoint="/mnt"}'), general)
            self.assertIn("< 8 and", general)
            self.assertIn('instance=~"station(-[0-9]+)?",mountpoint="/mnt"}', own)
            self.assertIn("< 2 and", own)
            self.assertNotIn("unless", own)

    def test_a_value_that_would_break_the_expression_is_refused(self):
        for bad in ({"/mnt": "2"}, {"/mnt": 0}, {'/mnt"}': 2}, {"mnt": 2}):
            code, output = self.render(alert_disk_free_pct=bad)
            self.assertNotEqual(code, 0, bad)
            self.assertIn("alert_disk_free_pct", output)


if __name__ == "__main__":
    unittest.main()
