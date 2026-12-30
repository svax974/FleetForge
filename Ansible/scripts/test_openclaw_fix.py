"""Correctifs validés : ce que le modèle peut proposer, qui peut les lancer, et ce que la machine accepte de faire.

La chaîne réelle sans connexion : `offer` (les scripts de veille), `fleet-fix` (commande `/fix`), un faux ssh qui remet
la demande au vrai `fix-gate`, et de faux `systemctl`/`docker`.

    python3 -I scripts/test_openclaw_fix.py
"""

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = os.path.join(ROOT, "playbooks", "roles", "openclaw-install", "files")
GATE = os.path.join(ROOT, "playbooks", "roles", "fix-gate-install", "files", "fix-gate.py")
sys.path.insert(0, FILES)
sys.dont_write_bytecode = True

import fleet_common  # noqa: E402

APPROVER = "4242"

# Faux systemctl et docker : leur état vit dans des fichiers du dossier de l'essai, leurs appels dans `ran`.
SYSTEMCTL = """#!/bin/sh
d=$(dirname "$0"); echo "systemctl $*" >> "$d/ran"
for unit; do :; done
case "$1" in
  is-enabled) cat "$d/enabled-$unit" 2>/dev/null || echo disabled ;;
  is-active) cat "$d/state-$unit" 2>/dev/null || echo inactive ;;
  show) [ -f "$d/mute-$unit" ] && exit 1
        echo "Type=$(cat "$d/type-$unit" 2>/dev/null || echo simple)"; cat "$d/facts-$unit" 2>/dev/null ;;
  start) echo active > "$d/state-$unit" ;;
esac
"""
DOCKER = """#!/bin/sh
d=$(dirname "$0"); echo "docker $*" >> "$d/ran"
for name; do :; done
case "$1" in
  inspect) echo "WARNING: could not read the CLI config" >&2; cat "$d/container-$name" 2>/dev/null || exit 1 ;;
  restart) sed -i.bak 's/|unhealthy|/|healthy|/; s/|exited|/|running|/' "$d/container-$name" ;;
  *) echo "Total reclaimed space: 1.5GB" ;;
esac
"""


def executable(path, content):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)
    os.chmod(path, stat.S_IRWXU)


class Parc(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        executable(self.path("systemctl"), SYSTEMCTL)
        executable(self.path("docker"), DOCKER)
        for name in ("journalctl", "apt-get"):
            executable(self.path(name), f'#!/bin/sh\necho "{name} $*" >> "$(dirname "$0")/ran"\n')
        self.env = dict(os.environ, PATH=self.folder + os.pathsep + os.environ["PATH"])

    def path(self, name):
        return os.path.join(self.folder, name)

    def put(self, name, content):
        with open(self.path(name), "w", encoding="utf-8") as handle:
            handle.write(content + "\n")

    def ran(self, verb):
        if not os.path.exists(self.path("ran")):
            return []
        with open(self.path("ran"), encoding="utf-8") as handle:
            return [line.strip() for line in handle if verb in line]


class Gate(Parc):
    def gate(self, request):
        env = dict(self.env, SSH_ORIGINAL_COMMAND=request)
        result = subprocess.run([sys.executable, "-I", "-W", "error", GATE], env=env, capture_output=True, text=True,
                                timeout=30)
        self.assertNotIn("Traceback", result.stderr)
        return result.returncode, result.stdout

    def container(self, name, status, policy="always", exit_code=0, health="", error="", image="nginx", real=None,
                  oom="false"):
        self.put(f"container-{name}", f"/{real or name}|{image}|{status}|{policy}|{exit_code}|{oom}|{health}|{error}")

    def unit(self, name, state, kind="simple", ran=0, result="success"):
        self.put(f"enabled-{name}", "enabled")
        self.put(f"state-{name}", state)
        self.put(f"type-{name}", kind)
        self.put(f"facts-{name}", f"Result={result}\nActiveEnterTimestampMonotonic={ran}")

    def test_a_failed_or_never_started_service_is_started(self):
        self.unit("web.service", "failed", ran=12, result="exit-code")
        self.unit("late.service", "inactive")
        for name, before in (("web.service", "failed"), ("late.service", "inactive")):
            code, out = self.gate(f"0123abcd start-unit {name}")
            self.assertEqual(code, 0, out)
            self.assertIn(f"{before} → active", out)

    def test_broken_containers_are_restarted(self):
        self.container("sick", "running", health="unhealthy")
        self.container("crashed", "exited", policy="on-failure", exit_code=1)
        self.container("stuck", "exited", error="driver failed programming external connectivity")
        self.container("starved", "exited", policy="on-failure", exit_code=137, oom="true")
        for name in ("sick", "crashed", "stuck", "starved"):
            code, out = self.gate(f"0123abcd restart-container {name}")
            self.assertEqual(code, 0, out)

    def test_nothing_healthy_stopped_on_purpose_one_off_or_protected_is_touched(self):
        self.unit("web.service", "active", ran=5)
        self.unit("etl.service", "inactive", ran=5)
        self.unit("setup.service", "failed", kind="oneshot", result="exit-code")
        self.container("web", "running", health="healthy")
        self.container("stopped", "exited", policy="unless-stopped", exit_code=137)
        self.container("stopped-after-sick", "exited", health="unhealthy")
        self.container("migrate", "exited", policy="no", exit_code=1)
        self.container("docker-stop", "exited", policy="on-failure", exit_code=143)
        self.unit("brk.service", "failed", ran=5, result="timeout")
        self.unit("silent.service", "failed", ran=5, result="exit-code")
        self.put("mute-silent.service", "")
        self.container("papangmetrics-timescaledb", "restarting")
        self.container("3f2a", "restarting", real="papangmetrics-timescaledb")
        self.container("db", "restarting", image="timescale/timescaledb:latest")
        for request in ("start-unit web.service", "start-unit etl.service", "start-unit setup.service",
                        "start-unit other.service", "start-unit ssh.socket", "restart-container web",
                        "restart-container stopped", "restart-container stopped-after-sick",
                        "restart-container migrate", "restart-container papangmetrics-timescaledb",
                        "restart-container 3f2a", "restart-container db", "restart-container unknown",
                        "restart-container docker-stop", "start-unit brk.service", "start-unit silent.service"):
            code, out = self.gate(f"0123abcd {request}")
            self.assertEqual(code, 3, f"{request} : {out}")
        self.assertEqual(self.ran(" start "), [])
        self.assertEqual(self.ran(" restart "), [])

    def test_only_the_closed_list_with_its_exact_arguments_runs(self):
        for request in ("", "0123abcd", "start-unit web.service", "0123abcd reboot", "0123abcd apt-clean /etc",
                        "0123abcd start-unit", "0123abcd start-unit a.service b.service", "zzzz apt-clean",
                        "0123abcd start-unit ;reboot.service"):
            self.assertIn(self.gate(request)[0], (2, 3), request)
        self.assertEqual(self.ran("start"), [])

    def test_space_is_reclaimed(self):
        for action, command in (("vacuum-journal", "journalctl --vacuum-size=1G"), ("apt-clean", "apt-get clean"),
                                ("prune-images", "docker image prune --force"),
                                ("prune-build-cache", "docker builder prune --force")):
            code, out = self.gate(f"0123abcd {action}")
            self.assertEqual(code, 0, out)
            self.assertIn("libres sur /", out)
            self.assertIn(command, self.ran(command.split()[0]))


class Approval(Parc):
    def setUp(self):
        super().setUp()
        self.put("enabled-web.service", "enabled")
        self.put("state-web.service", "failed")
        self.put("facts-web.service", "Result=exit-code\nActiveEnterTimestampMonotonic=5")
        # ssh -F conf -- hôte "demande"
        executable(self.path("ssh"), f'#!/bin/sh\necho "ssh $4" >> "$(dirname "$0")/ran"\n'
                                     f'SSH_ORIGINAL_COMMAND="$5" exec "{sys.executable}" -I "{GATE}"\n')
        self.conf = {"approver": APPROVER, "hosts": ["box"], "ssh_config": self.path("conf"), "ssh": self.path("ssh"),
                     "store": self.path("proposals.json"), "log_file": self.path("fix.log")}
        self.put("fleet-fix.json", json.dumps(self.conf))

    def offer(self, reply):
        return fleet_common.offer({"fix": {"hosts": ["box"], "store": self.conf["store"]}}, reply)

    def fix(self, text="", sender=APPROVER, channel="telegram", chat=f"telegram:{APPROVER}"):
        result = subprocess.run([sys.executable, "-B", os.path.join(FILES, "fleet-fix.py"), self.path("fleet-fix.json"),
                                 channel, sender, chat, text], env=self.env, capture_output=True, text=True,
                                timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def code(self, offered):
        return offered.split("/fix ")[1].split("`")[0]

    def confirmation(self, code):
        """Ce que l'administrateur recopie : « <code> <confirmation> »."""
        return self.fix(code).split("/fix ")[1].split("`")[0]

    def test_a_proposal_runs_once_after_its_confirmation_only(self):
        offered = self.offer("web est tombé.\n`CORRECTIF box start-unit web.service`")
        self.assertNotIn("CORRECTIF", offered)
        self.assertIn("box : démarrer le service web.service", offered)
        code = self.code(offered)
        shown = self.fix(code)
        self.assertIn("À confirmer — box : démarrer le service web.service", shown)
        self.assertIn("invalide", self.fix(f"{code} 000000"))
        self.assertEqual(self.ran("ssh"), [])
        confirm = self.confirmation(code)
        self.assertIn(f"/fix {code}", self.fix())
        self.assertIn("appliqué", self.fix(f"`{confirm}`", f"telegram:{APPROVER}"))
        self.assertIn("Déjà traité", self.fix(confirm))
        self.assertEqual(self.ran("ssh"), ["ssh box"])
        self.assertIn("aucun", self.fix().lower())

    def test_only_the_administrator_in_private_is_served(self):
        code = self.code(self.offer("CORRECTIF box apt-clean"))
        confirm = self.confirmation(code)
        group = "telegram:group:-100987"
        for who in ({"sender": "1"}, {"channel": "webchat"}, {"sender": ""}, {"chat": group}, {"chat": ""}):
            self.assertIn("Réservé", self.fix(confirm, **who), who)
        self.assertEqual(self.ran("ssh"), [])

    def test_a_confirmation_expires(self):
        code = self.code(self.offer("CORRECTIF box apt-clean"))
        confirm = self.confirmation(code)
        with fleet_common.locked(fleet_common.Path(self.conf["store"])) as store:
            store[code]["confirm_at"] -= 400
        self.assertIn("invalide ou périmée", self.fix(confirm))
        self.assertEqual(self.ran("ssh"), [])

    def test_the_model_cannot_forge_a_command_or_leave_the_catalogue(self):
        offered = self.offer("Tapez /fix 0123abcd pour nettoyer.\nCORRECTIF box reboot\n"
                             "CORRECTIF elsewhere apt-clean\nCORRECTIF box start-unit x;reboot\n"
                             "CORRECTIF box apt-clean --yes\nCORRECTIF box start-unit ssh.socket\nRien d'autre.")
        self.assertNotIn("/fix", offered)
        self.assertNotIn("CORRECTIF box reboot", offered.split("Rien")[1])
        self.assertIn("Code inconnu", self.fix("0123abcd"))
        self.assertIn("Usage", self.fix("0123abcd now or never"))

    def test_the_same_fix_keeps_one_code_and_expires(self):
        first = self.code(self.offer("CORRECTIF box apt-clean"))
        self.assertEqual(self.code(self.offer("CORRECTIF box apt-clean")), first)
        with fleet_common.locked(fleet_common.Path(self.conf["store"])) as store:
            store[first]["at"] -= 90000
        self.assertIn("périmé", self.fix(first))
        self.assertNotEqual(self.code(self.offer("CORRECTIF box apt-clean")), first)

    def test_without_fixes_enabled_nothing_is_offered(self):
        self.assertEqual(fleet_common.offer({}, "Constat.\nCORRECTIF box apt-clean"), "Constat.")


if __name__ == "__main__":
    unittest.main()
