#!/usr/bin/env python3
#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""`disabled_services` : les tâches et le gabarit du rôle, joués en local sur un inventaire fictif (aucun hôte).
    python3 -I Ansible/scripts/test_alert_disabled_services.py -v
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

RULES = {"groups": [{"name": "services", "rules": [
    {"alert": "ServiceDown", "expr": "service_up == 0"},
    {"alert": "ServiceCheckFailing", "expr": "service_check_up == 0"},
    {"alert": "TargetDown", "expr": "up == 0"}]}]}


def machine(port, **extra):
    return dict({"ansible_host": "203.0.113.10", "ansible_port": port}, **extra)


@unittest.skipUnless(shutil.which("ansible-playbook"), "ansible-playbook absent")
class DisabledServicesTests(unittest.TestCase):
    def render(self, proxy, exemptions=None):
        hosts = {"proxy": proxy, "station": machine(22), "vpn": machine(22), "other": machine(1220)}
        inventory = {"all": {"children": {"parc": {"hosts": hosts}}}}
        play = [{"hosts": "localhost", "gather_facts": False,
                 "vars": {"parc_name": "parc", "prom_alert_exemptions": exemptions or {}, "rules": RULES},
                 "tasks": [
                     {"ansible.builtin.include_tasks": os.path.join(ROLE, "tasks", "off-services.yml")},
                     {"ansible.builtin.set_fact": {"prom_alert_rules": "{{ rules }}"}},
                     {"ansible.builtin.template": {"src": os.path.join(ROLE, "templates", "alerts-final.yml.j2"),
                                                   "dest": "{{ out }}"}}]}]
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in (("inventory.yml", inventory), ("play.yml", play)):
                with open(os.path.join(tmp, name), "w") as handle:
                    yaml.safe_dump(content, handle)
            out = os.path.join(tmp, "alerts.yml")
            done = subprocess.run(["ansible-playbook", "-i", os.path.join(tmp, "inventory.yml"), "-c", "local",
                                   os.path.join(tmp, "play.yml"), "-e", json.dumps({"out": out})],
                                  capture_output=True, text=True, timeout=180, cwd=tmp)
            if done.returncode:
                return done.returncode, done.stdout + done.stderr
            with open(out) as handle:
                return 0, {r["alert"]: " ".join(r["expr"].split()) for r in yaml.safe_load(handle)["groups"][0]["rules"]}

    def test_a_service_of_a_disabled_entry_is_ignored_on_its_machine_only(self):
        code, rules = self.render(machine(22, disabled=True, disabled_services=["nginx"]))
        self.assertEqual(code, 0, rules)
        selector = 'service_up{instance=~"(proxy|station|vpn)(-[0-9]+)?", service=~"(nginx)"}'
        self.assertEqual(rules["ServiceDown"], "(service_up == 0) unless on (instance, service) " + selector)
        self.assertEqual(rules["ServiceCheckFailing"],
                         "(service_check_up == 0) unless on (instance, service) " + selector)
        self.assertEqual(rules["TargetDown"], "up == 0")

    def test_enabling_the_entry_again_restores_the_alert(self):
        code, rules = self.render(machine(22, disabled_services=["nginx"]))
        self.assertEqual(code, 0, rules)
        self.assertEqual(rules["ServiceDown"], "service_up == 0")

    def test_it_stacks_with_a_host_exemption(self):
        code, rules = self.render(machine(22, disabled=True, disabled_services=["nginx"]),
                                  exemptions={"ServiceDown": ["other"]})
        self.assertEqual(code, 0, rules)
        self.assertTrue(rules["ServiceDown"].startswith(
            '((service_up == 0) unless on (instance) up{instance=~"(other)(-[0-9]+)?"}) unless on (instance, service)'),
            rules["ServiceDown"])

    def test_a_string_or_a_pattern_is_refused(self):
        for bad in ("nginx", [".*"]):
            with self.subTest(bad=bad):
                code, out = self.render(machine(22, disabled=True, disabled_services=bad))
                self.assertNotEqual(code, 0)
                self.assertIn("disabled_services", out)


if __name__ == "__main__":
    unittest.main()
