#!/usr/bin/env python3
"""Confinement des services qui tournent sous le compte d'administration (docker + sudo sans mot de passe).

Chaque unité du pipeline inclut `playbooks/lib/unit-confinement.j2`, et ce fragment garde les lignes sans lesquelles un
service compromis redevient root. Les évasions elles-mêmes (socket Docker, sudo, `systemd-run --user`, `/proc/<pid>/root`,
ptrace d'un processus libre du même compte) ont été tentées dans un systemd 255 le 31/12/2026 : toutes réussissent sans
le fragment, aucune avec ; sans `PrivateUsers`, `/proc/<pid>/root` et ptrace réussissent de nouveau.

    python3 -I scripts/test_unit_confinement.py
"""

import os
import re
import unittest

try:
    import jinja2
except ImportError:  # python3 du système : `<préfixe d'ansible>/libexec/bin/python -I scripts/…`
    jinja2 = None

PLAYBOOKS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "playbooks")
UNITS = [
    ("brk-install", "brk.service"),
    ("esplora-install", "esplora.service"),
    ("rpcbtc-install", "bitcoind.service"),
    ("papangmetrics-api-install", "papangmetrics-api.service"),
    ("papangmetrics-etl-install", "papangmetrics-etl.service"),
    ("timescale-ha-agent", "timescale-ha.service.j2"),
]


def read(*parts):
    with open(os.path.join(PLAYBOOKS, *parts), encoding="utf-8") as handle:
        return handle.read()


@unittest.skipUnless(jinja2, "jinja2 absent")
class Confinement(unittest.TestCase):
    def render(self, **values):
        env = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined)
        env.filters["bool"] = bool
        return env.from_string(read("lib", "unit-confinement.j2")).render(**values).splitlines()

    def test_the_fragment_keeps_every_decisive_line(self):
        lines = self.render(confined_read=["/home/srvc/a", "/home/srvc/b"], confined_write=["/home/srvc/c"])
        for expected in ("NoNewPrivileges=true", "PrivateUsers=true", "ProtectHome=tmpfs", "ProtectSystem=strict",
                         "InaccessiblePaths=-/run/docker.sock -/run/containerd -/run/dbus -/run/systemd/private",
                         "BindReadOnlyPaths=/home/srvc/a /home/srvc/b", "BindPaths=/home/srvc/c"):
            self.assertIn(expected, lines)
        self.assertFalse([line for line in lines if line.startswith("ReadWritePaths")])

    def test_it_can_be_switched_off_without_leaving_half_of_it(self):
        self.assertEqual([line for line in self.render(unit_confinement=False) if "=" in line], [])

    def test_every_pipeline_unit_includes_it_in_its_service_section(self):
        for role, name in UNITS:
            with self.subTest(unit=name):
                service = read("roles", role, "templates", name).split("\n[Service]\n", 1)[1].split("\n[Install]", 1)[0]
                self.assertEqual(len(re.findall(r"playbook_dir ~ '/lib/unit-confinement\.j2'", service)), 1)
                self.assertRegex(service, r"'confined_(read|write)': \[")
                self.assertNotRegex(service, r"(?m)^(ProtectHome|PrivateUsers|BindPaths)=")


if __name__ == "__main__":
    unittest.main()
