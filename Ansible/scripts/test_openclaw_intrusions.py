"""Détail des intrusions : il arrive à l'administrateur, et jamais au modèle.

La chaîne réelle sans connexion extérieure : la commande `/intrusions` avec un faux ssh et une fausse API Telegram,
`fleet-ssh` et les réglages rendus par Ansible, et `fleet-watch` avec un faux Alertmanager et un faux `openclaw`.

    python3 -I scripts/test_openclaw_intrusions.py
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPTS)
sys.dont_write_bytecode = True

from test_openclaw_alerts import WATCH, Alertmanager, alert, script  # noqa: E402

ROLE = os.path.join(SCRIPTS, "..", "playbooks", "roles", "openclaw-install")
COMMAND = os.path.join(ROLE, "files", "fleet-intrusions.py")
APPROVER = "4242"
TOKEN = "123:FAKEtoken"

FINDING = """security present=yes age=60s since=2026-12-30T08:00Z
source name=ssh ok=yes
attempts category=ssh total=1234
finding kind=new_account count=1
finding.detail kind=new_account first=2026-12-31T08:00Z last=2026-12-31T09:05Z events=2 ip=203.0.113.9 account=mallory
source.top ip=198.51.100.7 ssh=10 firewall=20 web=0 ban=1
account.targeted name=root count=100
account.targeted.other count=5
"""
CALM = "security present=yes age=60s since=2026-12-30T08:00Z\nsource name=ssh ok=yes\n"
# Faux ssh : le dernier argument est le verbe, l'avant-dernier la machine.
SSH = """#!/bin/sh
d=$(dirname "$0"); host=$4; echo "$*" >> "$d/asked"
[ -f "$d/report-$host" ] || exit 255
cat "$d/report-$host"
"""


class Telegram:
    def __init__(self):
        outer = self
        self.messages, self.paths, self.ok = [], [], True

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                outer.paths.append(self.path)
                outer.messages.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(200 if outer.ok else 401)
                self.end_headers()
                self.wfile.write(json.dumps({"ok": outer.ok}).encode())

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def text(self):
        return "\n".join(m["text"] for m in self.messages)


class Command(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.telegram = Telegram()
        self.addCleanup(self.telegram.close)
        script(self.path("ssh"), SSH)
        self.write("openclaw.json", json.dumps({"channels": {"telegram": {"botToken": TOKEN}}}))
        self.write("conf.json", json.dumps({
            "approver": APPROVER, "account": "", "parc": "essai", "ssh": self.path("ssh"), "ssh_config": "/dev/null",
            "machines": [["web", "web-alias"], ["db"]], "openclaw_config": self.path("openclaw.json"),
            "log_file": self.path("log"), "api": f"http://127.0.0.1:{self.telegram.server.server_address[1]}"}))
        self.write("report-web", CALM)
        self.write("report-db", CALM)

    def path(self, name):
        return os.path.join(self.folder, name)

    def write(self, name, text):
        with open(self.path(name), "w", encoding="utf-8") as handle:
            handle.write(text)

    def read(self, name):
        if not os.path.exists(self.path(name)):
            return ""
        with open(self.path(name), encoding="utf-8") as handle:
            return handle.read()

    def run_command(self, text="", channel="telegram", sender=APPROVER, chat=f"telegram:{APPROVER}"):
        result = subprocess.run([sys.executable, COMMAND, self.path("conf.json"), channel, sender, chat, text],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def test_only_the_administrator_in_private_reads_anything(self):
        for who in ({"channel": "discord"}, {"sender": "1"}, {"chat": f"telegram:group:{APPROVER}"}):
            self.assertIn("Réservé", self.run_command(**who), who)
        self.assertEqual((self.read("asked"), self.telegram.messages), ("", []))

    def test_the_detail_goes_to_telegram_and_openclaw_only_gets_a_receipt(self):
        self.write("report-db", FINDING)
        reply = self.run_command()
        for secret in ("203.0.113.9", "mallory", "db", "compte"):
            self.assertNotIn(secret, reply)
        sent = self.telegram.text()
        for expected in ("nouveau compte", "203.0.113.9", "mallory", "1 avec constats", "du 31/12 08:00 au 31/12 09:05",
                         "2 machines lues sur 2", "Répondre"):
            self.assertIn(expected, sent)
        self.assertEqual(self.telegram.messages[0]["chat_id"], APPROVER)
        self.assertEqual(self.telegram.paths, [f"/bot{TOKEN}/sendMessage"])
        self.assertNotIn("mallory", self.read("log"))

    def test_a_silent_or_blind_machine_is_never_reported_as_calm(self):
        os.remove(self.path("report-db"))
        self.write("report-web", "security present=yes age=7200s since=2026-12-30T08:00Z\nsource name=web ok=no\n")
        self.run_command()
        sent = self.telegram.text()
        for expected in ("1 machines lues sur 2", "Sans réponse exploitable : db", "relevé vieux de 120 min",
                         "sources illisibles : web"):
            self.assertIn(expected, sent)
        self.write("report-web", "security present=no # veille d'intrusion non installée ou sans relevé\n")
        self.run_command()
        self.assertIn("web (web-alias) : aucun relevé", self.telegram.messages[-1]["text"])

    def test_one_machine_by_any_of_its_names_is_read_once(self):
        self.write("report-web", FINDING)
        self.run_command("web-alias")
        sent = self.telegram.text()
        for expected in ("web (web-alias)", "ssh 1234", "198.51.100.7 : ssh 10, pare-feu 20", "root 100", "autres 5"):
            self.assertIn(expected, sent)
        self.assertEqual(self.read("asked").split()[-2:], ["web", "security"])
        self.assertEqual(len(self.read("asked").splitlines()), 1)

    def test_an_unknown_name_or_extra_words_read_nothing(self):
        for text in ("elsewhere", "web db", "-oProxyCommand=id"):
            self.assertIn("Usage", self.run_command(text), text)
        self.assertEqual((self.read("asked"), self.telegram.messages), ("", []))

    def test_a_failed_delivery_says_so_without_the_detail_nor_the_token(self):
        self.write("report-db", FINDING)
        self.telegram.ok = False
        reply = self.run_command()
        self.assertEqual(reply, "⚠️ Envoi impossible (HTTP 401).")
        self.assertNotIn(TOKEN, self.read("log"))

    def test_a_forged_answer_breaks_nothing_and_does_not_hide_the_other_machines(self):
        line = "finding.detail kind=new_account first=x last=y events=z account=a"
        self.write("report-web", "security present=yes age=x since=?\nfinding kind=new_account count=many\n"
                   + f"{line}\n" * 500)
        self.write("report-db", FINDING)
        self.run_command()
        sent = self.telegram.text()
        for expected in ("2 avec constats : web, db", "mallory", "de plus, voir la machine"):
            self.assertIn(expected, sent)
        self.assertEqual(len(self.telegram.messages), 1)

    def test_the_detail_is_sent_as_preformatted_text(self):
        self.write("report-db", FINDING.replace("account=mallory", "account=t.me/x"))
        self.run_command()
        message = self.telegram.messages[0]
        (entity,) = message["entities"]
        covered = message["text"].encode("utf-16-le")[:entity["length"] * 2].decode("utf-16-le")
        self.assertEqual((entity["type"], entity["offset"]), ("pre", 0))
        self.assertIn("t.me/x", covered)
        self.assertNotIn("Répondre", covered)

    def test_a_long_report_is_cut_into_bounded_messages(self):
        line = "finding.detail kind=new_listening_port first=2026-12-31T08:00Z last=2026-12-31T08:00Z events=1 path="
        self.write("report-web", CALM + "".join(f"{line}/{'x' * 190}{i}\n" for i in range(70)))
        self.run_command("web")
        self.assertGreater(len(self.telegram.messages), 1)
        self.assertLessEqual(len(self.telegram.messages), 4)
        self.assertTrue(all(len(m["text"]) <= 4096 for m in self.telegram.messages))


@unittest.skipUnless(shutil.which("ansible-playbook"), "ansible-playbook absent")
class Rendered(unittest.TestCase):
    """`fleet-ssh` et les réglages tels qu'Ansible les pose."""

    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.folder = folder.name
        tasks = "".join(f"""
    - ansible.builtin.template:
        src: {os.path.abspath(os.path.join(ROLE, "templates", name))}
        dest: {cls.folder}/{dest}
      vars:
        openclaw_intrusions_command_enabled: {enabled}""" for name, dest, enabled in (
            ("fleet-ssh.j2", "private", "true"), ("fleet-ssh.j2", "open", "false"),
            ("fleet-intrusions.json.j2", "conf.json", "true")))
        play = os.path.join(cls.folder, "play.yml")
        with open(play, "w", encoding="utf-8") as handle:
            handle.write("- hosts: localhost\n  gather_facts: false\n  tasks:" + tasks + "\n")
        hosts = os.path.join(cls.folder, "hosts.ini")
        with open(hosts, "w", encoding="utf-8") as handle:
            handle.write("localhost ansible_connection=local\nweb ansible_host=192.0.2.1\n"
                         "web-alias ansible_host=192.0.2.1\ndb ansible_host=192.0.2.2\n"
                         "db2 ansible_host=192.0.2.2 ansible_port=2222\n")
        variables = {"openclaw_fleet_hosts": ["db", "db2", "web", "web-alias"], "openclaw_fleet_ssh_config": "/dev/null",
                     "openclaw_heartbeat_to": 4242, "openclaw_heartbeat_account_id": "", "parc_name": "essai",
                     "openclaw_prefix": "/oc", "openclaw_home": "/home/oc", "openclaw_watch_agent": "watch",
                     "openclaw_mask_journal_identities": False}
        result = subprocess.run(["ansible-playbook", "-i", hosts, play, "-e", json.dumps(variables)],
                                env=dict(os.environ, OBJC_DISABLE_INITIALIZE_FORK_SAFETY="YES"),
                                capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise AssertionError(result.stdout[-2000:] + result.stderr[-2000:])

    def fleet_ssh(self, name, *args):
        with open(os.path.join(self.folder, name), encoding="utf-8") as handle:
            text = handle.read().replace("exec /usr/bin/ssh", "exec echo ssh")
        path = os.path.join(self.folder, name + ".test")
        script(path, text)
        return subprocess.run([path, *args], capture_output=True, text=True, timeout=30)

    def test_the_agent_cannot_ask_for_the_intrusion_detail(self):
        for args in (["security"], ["security", "x"], ["security x"], [" security"], ["", "security"], ["'security'"],
                     ["sec\\urity"], ['sec"urity"'], ["\tsecurity"], ["\nsecurity"]):
            result = self.fleet_ssh("private", "db", *args)
            self.assertEqual((result.returncode, result.stdout), (2, ""), args)
        self.assertIn("/intrusions", self.fleet_ssh("private", "db", "security").stderr)
        for args in (["status", "brk"], ["logs", "unit", "security-agent"], ["firewall"]):
            self.assertEqual(self.fleet_ssh("private", "db", *args).returncode, 0, args)
        self.assertEqual(self.fleet_ssh("open", "db", "security").returncode, 0)

    def test_each_machine_appears_once_with_all_its_names(self):
        with open(os.path.join(self.folder, "conf.json"), encoding="utf-8") as handle:
            conf = json.load(handle)
        self.assertEqual(sorted(conf["machines"]), [["db"], ["db2"], ["web", "web-alias"]])
        self.assertEqual(conf["approver"], "4242")


class Watch(unittest.TestCase):
    """Les alertes d'intrusion partent sans le modèle."""

    OPENCLAW = """#!/bin/sh
d=$(dirname "$0")
if [ "$1" = agent ]; then echo called >> "$d/agent"; echo RAS; exit 0; fi
for last; do :; done
printf '%s\\n' "$last" >> "$d/sent"
"""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.am = Alertmanager()
        self.addCleanup(self.am.close)
        script(os.path.join(self.folder, "openclaw"), self.OPENCLAW)

    def watch(self, private=True):
        conf = os.path.join(self.folder, "watch.json")
        with open(conf, "w", encoding="utf-8") as handle:
            json.dump({"source": "alertmanager", "alertmanager": f"http://127.0.0.1:{self.am.port}", "ignore": [],
                       "hosts": {}, "renotify_hours": 6, "expect_watchdog": False, "fix": None,
                       "intrusions_command": private, "state_file": os.path.join(self.folder, "state.json"),
                       "binary": os.path.join(self.folder, "openclaw"), "agent": "watch", "channel": "telegram",
                       "account": "", "to": "4242", "model": "", "thinking": "off", "timeout": 30,
                       "quiet_reply": "RAS", "prompt": "p"}, handle)
        result = subprocess.run([sys.executable, WATCH, conf], capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)

    def read(self, name):
        path = os.path.join(self.folder, name)
        if not os.path.exists(path):
            return ""
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    def test_an_intrusion_alert_is_sent_once_without_waking_the_model(self):
        self.am.alerts = [alert("IntrusionNewAccount", "web", "critical")]
        self.watch()
        self.watch()
        sent = self.read("sent")
        self.assertEqual(sent.count("IntrusionNewAccount sur web"), 1)
        self.assertIn("Détail : /intrusions", sent)
        self.assertEqual(self.read("agent"), "")

    def test_a_later_finding_of_the_same_kind_is_told_again(self):
        self.am.alerts = [alert("IntrusionNewAccount", "web", "critical")]
        self.watch()
        self.am.alerts = [{**self.am.alerts[0], "startsAt": "2026-12-31T11:00:00Z"}]
        self.watch()
        self.assertEqual(self.read("sent").count("IntrusionNewAccount sur web"), 2)

    def test_an_alert_that_stays_is_not_repeated_when_another_one_clears(self):
        first, second = alert("IntrusionNewAccount", "web", "critical"), alert("IntrusionNewPrivilege", "db", "critical")
        self.am.alerts = [first, second]
        self.watch()
        self.am.alerts = [second]
        self.watch()
        self.am.alerts = [first, second]
        self.watch()
        self.assertEqual(self.read("sent").count("IntrusionNewPrivilege sur db"), 1)
        self.assertEqual(self.read("sent").count("IntrusionNewAccount sur web"), 1)

    def test_other_alerts_still_go_to_the_model_without_the_intrusion_ones(self):
        self.am.alerts = [alert("IntrusionNewAccount", "web", "critical"), alert("Down", "db")]
        self.watch()
        self.assertEqual(self.read("agent").count("called"), 1)
        with open(os.path.join(self.folder, "state.msg"), encoding="utf-8") as handle:
            asked = handle.read()
        self.assertIn("Down", asked)
        self.assertNotIn("Intrusion", asked)

    def test_without_the_command_nothing_changes(self):
        self.am.alerts = [alert("IntrusionNewAccount", "web", "critical")]
        self.watch(private=False)
        self.assertEqual(self.read("agent").count("called"), 1)


if __name__ == "__main__":
    unittest.main()
