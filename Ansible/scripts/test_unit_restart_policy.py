"""Unités systemd livrées par les rôles : aucune ne doit pouvoir être ABANDONNÉE.

Constat du 30/12/2026 (brk1) : après un arrêt brutal, BRK est sorti en erreur tant
que bitcoind n'était pas prêt ; `StartLimitBurst=5` l'a laissé à terre. L'API et
l'ETL PapangMetrics en étaient à 3 redémarrages sur 5.

La contrepartie d'une limite levée est une boucle de crash invisible : le test tient
donc aussi l'alerte et la métrique qui la remontent.

    python3 -I scripts/test_unit_restart_policy.py
"""

import glob
import os
import re
import unittest

ROLES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "playbooks", "roles")

# Limite finie conservée : ces services n'ont pas été en cause. À revoir si l'un
# d'eux se met à attendre un autre service au démarrage.
FINITE_LIMIT_ALLOWED = {"fleetforge.service", "pushgateway.service.j2"}

# Défaut systemd : 5 démarrages en 10 s, hors d'atteinte à partir de 3 s d'attente.
MIN_RESTART_SEC = 3


def units():
    for folder in ("templates", "files"):
        yield from glob.glob(os.path.join(ROLES, "*", folder, "*.service*"))


def directive(text, name):
    values = re.findall(rf"^{name}=(.*)$", text, re.MULTILINE)
    return values[-1].strip() if values else None


def can_give_up(text):
    if directive(text, "Restart") in (None, "no"):
        return False
    if directive(text, "StartLimitIntervalSec") == "0":
        return False
    if directive(text, "StartLimitBurst") or directive(text, "StartLimitIntervalSec"):
        return True
    wait = directive(text, "RestartSec")
    return not (wait and wait.isdigit() and int(wait) >= MIN_RESTART_SEC)


def read(*parts):
    with open(os.path.join(ROLES, *parts), encoding="utf-8") as handle:
        return handle.read()


class RestartPolicy(unittest.TestCase):
    def test_the_rule_catches_a_finite_limit_and_the_100ms_default(self):
        self.assertTrue(can_give_up("Restart=always\nRestartSec=30\nStartLimitIntervalSec=900\nStartLimitBurst=5\n"))
        self.assertTrue(can_give_up("Restart=on-failure\n"))
        self.assertFalse(can_give_up("StartLimitIntervalSec=0\nRestart=always\n"))
        self.assertFalse(can_give_up("Restart=always\nRestartSec=15\n"))

    def test_no_unit_can_be_abandoned(self):
        found = list(units())
        self.assertGreater(len(found), 10, "aucune unité trouvée : chemin à revoir")
        abandoned = []
        for path in found:
            with open(path, encoding="utf-8") as handle:
                if can_give_up(handle.read()) and os.path.basename(path) not in FINITE_LIMIT_ALLOWED:
                    abandoned.append(os.path.relpath(path, ROLES))
        self.assertEqual(abandoned, [], "StartLimitIntervalSec=0 attendu (+ RestartSteps)")

    def test_a_restart_loop_stays_visible(self):
        self.assertIn("--collector.systemd.enable-restarts-metrics",
                      read("exporter-sys-install", "templates", "node_exporter.service"))
        self.assertIn("alert: SystemdUnitRestartLoop",
                      read("prometheus-alerts-update", "templates", "alerts.yml.j2"))


if __name__ == "__main__":
    unittest.main()
