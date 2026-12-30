"""OpenClaw : les alertes lues par la passerelle en lecture seule (`fleet-ssh <hôte> alerts`).

La chaîne réelle, sans connexion extérieure : un faux Alertmanager sur 127.0.0.1, le vrai
`ro-gate`, le vrai `fleet-watch`, un faux `openclaw` qui note ce qu'on lui demande.

    python3 -I scripts/test_openclaw_alerts.py
"""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROLES = os.path.join(ROOT, "playbooks", "roles")
GATE = os.path.join(ROLES, "readonly-user-install", "files", "ro-gate.py")
WATCH = os.path.join(ROLES, "openclaw-install", "files", "fleet-watch.py")


def alert(name, instance, severity="warning", **notes):
    return {"labels": {"alertname": name, "instance": instance, "severity": severity, "secret_label": "hidden"},
            "annotations": {"summary": f"{name} sur {instance}", **notes}, "startsAt": "2026-12-30T10:00:00Z"}


class Alertmanager:
    """Rend `self.alerts`, comme l'API v2, sur un port libre."""

    def __init__(self):
        outer = self
        self.alerts, self.paths = [], []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                outer.paths.append(self.path)
                body = json.dumps(outer.alerts).encode()
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def gate(command):
    env = dict(os.environ, SSH_ORIGINAL_COMMAND=command)
    # `-W error` : un avertissement à la compilation s'afficherait à chaque appel sur l'hôte.
    return subprocess.run([sys.executable, "-I", "-W", "error", GATE], env=env, capture_output=True, text=True, timeout=30)


def script(path, text):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(path, stat.S_IRWXU)


class Gate(unittest.TestCase):
    def setUp(self):
        self.am = Alertmanager()
        self.addCleanup(self.am.close)

    def read(self):
        result = gate(f"alerts {self.am.port}")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        head, *rows = result.stdout.splitlines()
        return head, [json.loads(row) for row in rows]

    def test_one_line_per_alert_useful_fields_only_most_severe_first(self):
        self.am.alerts = [alert("Slow", "a"), alert("Down", "b", "critical", description="ligne 1\nligne\u2028deux " * 400)]
        head, rows = self.read()
        self.assertEqual(head, "alerts total=2 shown=2")
        self.assertEqual([row["labels"]["alertname"] for row in rows], ["Down", "Slow"])
        self.assertNotIn("secret_label", rows[0]["labels"])
        self.assertLessEqual(len(rows[0]["annotations"]["description"]), 300)
        self.assertEqual(self.am.paths, ["/api/v2/alerts?active=true&silenced=false&inhibited=false"])

    def test_values_are_redacted(self):
        self.am.alerts = [alert("Leak", "a", description="password=FAKEsecret123 -----BEGIN RSA PRIVATE KEY-----"),
                          alert("Url", "b", description="postgres://admin:FAKEpw@db/x")]
        rows = json.dumps(self.read()[1])
        for leaked in ("FAKEsecret123", "FAKEpw", "PRIVATE KEY-----"):
            self.assertNotIn(leaked, rows)

    def test_the_list_is_capped_and_says_so(self):
        self.am.alerts = [alert(f"A{i}", "a") for i in range(205)]
        head, rows = self.read()
        self.assertEqual((head, len(rows)), ("alerts total=205 shown=200", 200))

    def test_a_secret_on_the_line_below_its_section_is_masked(self):
        self.am.alerts = [alert("Leak", "a", description="credentials:\n  password: FAKEhunter2")]
        self.assertNotIn("FAKEhunter2", json.dumps(self.read()[1]))

    def test_unexpected_content_is_a_failure_not_an_empty_list(self):
        for content in (["text"], [{}], {"status": "error"}):
            self.am.alerts = content
            result = gate(f"alerts {self.am.port}")
            self.assertEqual(result.returncode, 1, content)
            self.assertTrue(result.stdout.startswith("échec"), result.stdout)

    def test_a_dead_alertmanager_is_a_failure_and_bad_arguments_are_refused(self):
        self.am.close()
        result = gate(f"alerts {self.am.port}")
        self.assertEqual(result.returncode, 1)
        self.assertTrue(result.stdout.startswith("échec"), result.stdout)
        for command in ("alerts abc", "alerts 0", "alerts 9093 /x", "alerts 70000", "alerts \u00b2"):
            self.assertEqual(gate(command).returncode, 2, command)


class Watch(unittest.TestCase):
    def setUp(self):
        self.am = Alertmanager()
        self.addCleanup(self.am.close)
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.calls = self.path("calls")
        # fleet-ssh : « hôte verbe… » devient la commande forcée de la passerelle.
        script(self.path("fleet-ssh"),
               f'#!/bin/sh\n[ "$1" = am1 ] || exit 2\nshift\nSSH_ORIGINAL_COMMAND="$*" exec "{sys.executable}" -I "{GATE}"\n')
        script(self.path("openclaw"),
               f'#!{sys.executable}\nimport json, sys\n'
               f'import os\n'
               f'open({self.calls!r}, "a").write(json.dumps(sys.argv[1:]) + "\\n")\n'
               f'sys.exit(1) if sys.argv[1] == "message" and os.path.exists({self.path("deaf")!r}) else None\n'
               f'sys.exit("modele refuse") if sys.argv[1] == "agent" and os.path.exists({self.path("mute")!r}) else None\n'
               'print("analyse") if sys.argv[1] == "agent" else None\n')

    def path(self, name):
        return os.path.join(self.folder.name, name)

    def run_watch(self):
        config = {"source": "gate", "ignore": ["muted"], "hosts": {"box": {"ip": "10.0.0.1", "roles": []}},
                  "gate": {"command": self.path("fleet-ssh"), "host": "am1", "port": self.am.port, "timeout": 20},
                  "renotify_hours": 6, "state_file": self.path("state.json"), "binary": self.path("openclaw"),
                  "agent": "watch", "channel": "telegram", "account": "", "to": "42", "model": "", "thinking": "off",
                  "timeout": 30, "quiet_reply": "RAS", "prompt": "Consigne."}
        with open(self.path("config.json"), "w", encoding="utf-8") as handle:
            json.dump(config, handle)
        result = subprocess.run([sys.executable, "-I", WATCH, self.path("config.json")],
                                capture_output=True, text=True, timeout=90)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        if not os.path.exists(self.calls):
            return []
        with open(self.calls, encoding="utf-8") as handle:
            calls = [json.loads(line) for line in handle]
        os.remove(self.calls)
        return calls

    def test_open_alerts_reach_the_agent_then_the_channel_once(self):
        self.am.alerts = [alert("Down", "box", "critical"), alert("Noise", "muted")]
        calls = self.run_watch()
        self.assertEqual([call[0] for call in calls], ["agent", "message"])
        with open(self.path("state.msg"), encoding="utf-8") as handle:
            message = handle.read()
        self.assertIn('"machine": "box"', message)
        self.assertNotIn("Noise", message)
        self.assertEqual(calls[1], ["message", "send", "--channel", "telegram", "--target", "42", "-m", "analyse"])
        self.assertEqual(self.run_watch(), [])

    def test_nothing_open_costs_nothing(self):
        self.am.alerts = [alert("Noise", "muted")]
        self.assertEqual(self.run_watch(), [])

    def test_an_unreadable_source_is_reported_once_never_taken_for_calm(self):
        self.am.close()
        calls = self.run_watch()
        self.assertEqual([call[0] for call in calls], ["message"])
        self.assertIn("injoignable", calls[0][-1])
        self.assertIn("am1", calls[0][-1])
        self.assertEqual(self.run_watch(), [])

    def test_a_failure_notice_that_did_not_leave_is_sent_again(self):
        self.am.close()
        open(self.path("deaf"), "w").close()
        self.assertEqual(len(self.run_watch()), 1)
        os.remove(self.path("deaf"))
        self.assertEqual(len(self.run_watch()), 1)
        self.assertEqual(self.run_watch(), [])

    def test_an_analysis_that_did_not_leave_is_retried_after_an_hour_only(self):
        self.am.alerts = [alert("Down", "box", "critical")]
        open(self.path("deaf"), "w").close()
        self.assertEqual(len(self.run_watch()), 2)
        self.assertEqual(self.run_watch(), [])
        with open(self.path("state.json"), encoding="utf-8") as handle:
            state = json.load(handle)
        state["notified_at"] -= 3600
        with open(self.path("state.json"), "w", encoding="utf-8") as handle:
            json.dump(state, handle)
        self.assertEqual(len(self.run_watch()), 2)

    def test_a_failed_analysis_says_why_and_lists_the_alerts(self):
        self.am.alerts = [alert("Down", "box", "critical")]
        open(self.path("mute"), "w").close()
        text = self.run_watch()[-1][-1]
        self.assertIn("modele refuse", text)
        self.assertIn("Down", text)

    def test_a_gate_without_the_verb_is_a_failure(self):
        script(self.path("fleet-ssh"), '#!/bin/sh\necho "Verbes disponibles"\nexit 2\n')
        calls = self.run_watch()
        self.assertIn("injoignable", calls[0][-1])

    def test_alerts_left_out_are_said_even_when_those_shown_are_muted(self):
        self.am.alerts = [alert(f"A{i}", "muted") for i in range(203)]
        calls = self.run_watch()
        self.assertEqual([call[0] for call in calls], ["agent", "message"])
        self.assertIn("3 alertes de plus", calls[1][-1])


PLAYBOOK = """
- hosts: localhost
  gather_facts: false
  tasks:
    - ansible.builtin.include_vars:
        file: "{{ role }}/defaults/main.yml"
    - ansible.builtin.add_host:
        name: am1
        groups: [testparc]
        ansible_host: 10.0.0.9
        ansible_roles: [alertmanager]
    - ansible.builtin.copy:
        content: "{{ lookup('ansible.builtin.template', 'fleet-watch.json.j2') }}"
        dest: "{{ out }}"
"""


@unittest.skipUnless(shutil.which("ansible-playbook"), "ansible-playbook absent")
class Configuration(unittest.TestCase):
    def render(self, **extra):
        role = os.path.join(ROLES, "openclaw-install")
        with tempfile.TemporaryDirectory() as folder:
            os.symlink(os.path.join(role, "templates"), os.path.join(folder, "templates"))
            playbook, out = os.path.join(folder, "play.yml"), os.path.join(folder, "out.json")
            with open(playbook, "w", encoding="utf-8") as handle:
                handle.write(PLAYBOOK)
            variables = {"role": role, "out": out, "parc_name": "testparc", "remote_username": "admin",
                         "openclaw_fleetwatch_source": "gate",
                         "ansible_python_interpreter": "{{ ansible_playbook_python }}", **extra}
            result = subprocess.run(["ansible-playbook", "-i", "localhost,", "-c", "local", playbook,
                                     "-e", json.dumps(variables)],
                                    cwd=folder, capture_output=True, text=True, timeout=120,
                                    env=dict(os.environ, OBJC_DISABLE_INITIALIZE_FORK_SAFETY="YES"))
            self.assertEqual(result.returncode, 0, result.stdout[-2000:] + result.stderr[-2000:])
            with open(out, encoding="utf-8") as handle:
                return json.load(handle)

    def test_the_gate_source_points_at_the_alertmanager_host(self):
        config = self.render(openclaw_watch_prometheus_tools=[])
        self.assertEqual(config["source"], "gate")
        self.assertEqual(config["gate"], {"command": "/usr/local/bin/fleet-ssh", "host": "am1", "port": 9093,
                                          "timeout": 60})
        self.assertNotIn("prometheus", config["prompt"].lower())
        self.assertIn("fleet-ssh", config["prompt"])

    def test_the_prompt_keeps_prometheus_when_its_tools_are_given(self):
        config = self.render(openclaw_fleetwatch_source="alertmanager")
        self.assertNotIn("gate", config)
        self.assertIn("prometheus_query", config["prompt"])


if __name__ == "__main__":
    unittest.main()
