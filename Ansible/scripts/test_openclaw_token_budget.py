"""OpenClaw : le heartbeat natif reste désactivé et les réponses du modèle sont plafonnées.

Constat du 30/12/2026 (papanglabs) : 9,86 $ en moins de dix jours, dépensés par le
heartbeat natif qui rejouait toute la session toutes les 30 min.

Le vrai fichier de tâches est joué par ansible-playbook, en local, face à un faux
`openclaw` : aucune connexion.

    python3 -I scripts/test_openclaw_token_budget.py
"""

import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROLES = os.path.join(ROOT, "playbooks", "roles")
TASKS = os.path.join(ROLES, "openclaw-install", "tasks")

JOBS = {"jobs": [
    {"id": "hb-main", "name": "heartbeat-main", "enabled": True},
    {"id": "hb-watch", "name": "heartbeat-watch", "enabled": True},
    {"id": "hb-off", "name": "heartbeat-old", "enabled": False},
    {"id": "fleet", "name": "fleet-watch", "enabled": True},
    {"id": "unnamed", "enabled": True},
]}

PLAYBOOK = """
- hosts: localhost
  gather_facts: false
  tasks:
    - ansible.builtin.include_role:
        name: openclaw-install
        tasks_from: token-budget
"""


def play(**extra):
    """Joue token-budget.yml et rend les appels faits à `openclaw`."""
    with tempfile.TemporaryDirectory() as folder:
        calls, jobs = os.path.join(folder, "calls"), os.path.join(folder, "jobs.json")
        fake, playbook = os.path.join(folder, "openclaw"), os.path.join(folder, "play.yml")
        with open(jobs, "w", encoding="utf-8") as handle:
            json.dump(JOBS, handle)
        with open(fake, "w", encoding="utf-8") as handle:
            handle.write(f'#!/bin/sh\necho "$*" >> "{calls}"\n[ "$1 $2" = "automations list" ] && cat "{jobs}"\nexit 0\n')
        os.chmod(fake, stat.S_IRWXU)
        with open(playbook, "w", encoding="utf-8") as handle:
            handle.write(PLAYBOOK)
        variables = {"ansible_become": False, "openclaw_binary": fake, "openclaw_home": folder,
                     "openclaw_user": "nobody", "openclaw_as_user": "",
                     "ansible_python_interpreter": "{{ ansible_playbook_python }}", **extra}
        env = dict(os.environ, ANSIBLE_ROLES_PATH=ROLES, OBJC_DISABLE_INITIALIZE_FORK_SAFETY="YES")
        result = subprocess.run(["ansible-playbook", "-i", "localhost,", "-c", "local", playbook,
                                 "-e", json.dumps(variables)],
                                cwd=folder, env=env, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise AssertionError(result.stdout[-2000:] + result.stderr[-2000:])
        if not os.path.exists(calls):
            return []
        with open(calls, encoding="utf-8") as handle:
            return handle.read().splitlines()


@unittest.skipUnless(shutil.which("ansible-playbook"), "ansible-playbook absent")
class TokenBudget(unittest.TestCase):
    def test_active_heartbeats_are_disabled_and_nothing_else(self):
        calls = play()
        self.assertEqual([c for c in calls if c.startswith("automations disable")],
                         ["automations disable hb-main", "automations disable hb-watch"])

    def test_the_answer_length_is_capped(self):
        self.assertIn("config set agents.defaults.params.maxTokens 8000 --strict-json", play())

    def test_an_operator_can_keep_both(self):
        self.assertEqual(play(openclaw_native_heartbeat_enabled=True, openclaw_max_output_tokens=0), [])


class NoRemovedSetting(unittest.TestCase):
    def test_no_task_writes_the_setting_the_schema_rejects(self):
        for name in os.listdir(TASKS):
            with open(os.path.join(TASKS, name), encoding="utf-8") as handle:
                code = "\n".join(line for line in handle.read().splitlines() if not line.lstrip().startswith("#"))
            self.assertIsNone(re.search(r"(config set|\"path\":)\s*\"?(agents\.defaults\.heartbeat|skills\.workshop)", code), name)


if __name__ == "__main__":
    unittest.main()
