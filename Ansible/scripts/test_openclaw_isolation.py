"""OpenClaw isolé : chemins réécrits à la migration, seul fleet-ssh pour les agents restreints.

Aucune connexion : un faux état en dossier temporaire, et le vrai fichier de tâches joué
par ansible-playbook, en local, face à un faux `openclaw`.

    python3 -I scripts/test_openclaw_isolation.py
"""

import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROLES = os.path.join(ROOT, "playbooks", "roles")
ROLE = os.path.join(ROLES, "openclaw-install")



def load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROLE, "files", file))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rehome_state = load("rehome_state", "rehome_state.py")
scan_secrets = load("scan_secrets", "scan_secrets.py")
put_file = load("put_file", "put-file.py")

OLD, NEW = "/home/admin", "/home/openclaw"


def write(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(content)


def read(path):
    with open(path, "rb") as handle:
        return handle.read()


class Rehome(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = self.folder.name

    def path(self, *parts):
        return os.path.join(self.root, *parts)

    def test_texts_links_and_databases_follow_the_new_home(self):
        write(self.path("openclaw.json"), b'{"home":"/home/admin","ws":"/home/admin/.openclaw/ws"}')
        write(self.path("lookalike"), b"/home/administrator/x /home/admin-old/x")
        os.symlink(OLD + "/.openclaw/tools/node-v1", self.path("node"))
        database = sqlite3.connect(self.path("state.sqlite"))
        database.execute("create table jobs (store_key text primary key, job blob)")
        database.execute("insert into jobs values (?, ?)", (OLD + "/.openclaw/cron", b"\x00" + OLD.encode()))
        database.commit()
        database.close()

        counts, failures = rehome_state.rehome_tree(self.root, OLD, NEW)

        self.assertEqual(failures, [])
        self.assertEqual(counts, {"files": 1, "links": 1, "values": 1})
        self.assertEqual(read(self.path("openclaw.json")),
                         b'{"home":"/home/openclaw","ws":"/home/openclaw/.openclaw/ws"}')
        self.assertEqual(read(self.path("lookalike")), b"/home/administrator/x /home/admin-old/x")
        self.assertEqual(os.readlink(self.path("node")), NEW + "/.openclaw/tools/node-v1")
        database = sqlite3.connect(self.path("state.sqlite"))
        self.addCleanup(database.close)
        self.assertEqual(database.execute("select * from jobs").fetchone(),
                         (NEW + "/.openclaw/cron", b"\x00" + OLD.encode()))

    def test_cloned_repositories_and_node_modules_are_content(self):
        for folder in ("FleetForge", "node_modules"):
            write(self.path(folder, "file"), OLD.encode())
        rehome_state.rehome_tree(self.root, OLD, NEW)
        for folder in ("FleetForge", "node_modules"):
            self.assertEqual(read(self.path(folder, "file")), OLD.encode())


def run_tasks(folder, tasks_from, variables, loop=False):
    """Joue un fichier de tâches du rôle en local, sans élévation ni changement de compte."""
    playbook = os.path.join(folder, "play.yml")
    write(playbook, (PLAYBOOK % (tasks_from, LOOP if loop else "")).encode())
    variables = {"ansible_become": False, "openclaw_as_user": "", "openclaw_home": folder,
                 "openclaw_user": "nobody", "ansible_python_interpreter": "{{ ansible_playbook_python }}",
                 **variables}
    env = dict(os.environ, ANSIBLE_ROLES_PATH=ROLES, OBJC_DISABLE_INITIALIZE_FORK_SAFETY="YES")
    result = subprocess.run(["ansible-playbook", "-i", "localhost,", "-c", "local", playbook,
                             "-e", json.dumps(variables)],
                            cwd=folder, env=env, capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        raise AssertionError(result.stdout[-2000:] + result.stderr[-2000:])
    return result.stdout


PLAYBOOK = """
- hosts: localhost
  gather_facts: false
  tasks:
    - ansible.builtin.include_role:
        name: openclaw-install
        tasks_from: %s
%s"""

LOOP = """      loop: [watch, main]
      loop_control:
        loop_var: openclaw_restricted_agent
"""


@unittest.skipUnless(shutil.which("ansible-playbook"), "ansible-playbook absent")
class Approvals(unittest.TestCase):
    def apply(self, restrict_main, **extra):
        """Joue deux fois l'approbation face à un faux `openclaw` ; rend (document, appels)."""
        with tempfile.TemporaryDirectory() as folder:
            doc, calls = os.path.join(folder, "doc.json"), os.path.join(folder, "calls")
            fake = os.path.join(folder, "openclaw")
            write(doc, json.dumps({"version": 1, "agents": {"main": {"security": "full"},
                                                             "other": {"security": "full"},
                                                             "*": {"allowlist": [{"pattern": "/bin/sh"}]}}}).encode())
            write(fake, f'#!/bin/sh\necho "$1 $2" >> "{calls}"\n'
                        f'if [ "$2" = get ]; then printf \'{{"file":\'; cat "{doc}"; printf \'}}\'; fi\n'
                        f'if [ "$2" = set ]; then cat > "{doc}"; fi\n'.encode())
            os.chmod(fake, stat.S_IRWXU)
            for _ in range(2):
                run_tasks(folder, "fleet-ssh-approval",
                          {"openclaw_binary": fake, "openclaw_fleet_hosts": ["box1", "box.2"],
                           "openclaw_restrict_main_agent": restrict_main, **extra}, loop=True)
            return json.loads(read(doc)), read(calls).decode().splitlines()

    def test_every_restricted_agent_gets_only_fleet_ssh_then_nothing_changes(self):
        document, calls = self.apply(restrict_main=True)
        for name in ("watch", "main"):
            agent = document["agents"][name]
            self.assertEqual((agent["security"], agent["ask"], agent["askFallback"]), ("allowlist", "off", "deny"))
            self.assertEqual([entry["pattern"] for entry in agent["allowlist"]], ["/usr/local/bin/fleet-ssh"])
            pattern = agent["allowlist"][0]["argPattern"]
            self.assertTrue(re.match(pattern, "box.2 status brk"))
            for refused in ("boxx2 status", "box1 -oProxyCommand=id", "box1 a;id", "box1 a $(id)", "other ls"):
                self.assertIsNone(re.match(pattern, refused), refused)
        self.assertEqual(calls.count("approvals set"), 2)

    def test_the_intrusion_detail_is_left_out_of_the_allowed_commands(self):
        document, _ = self.apply(restrict_main=True, openclaw_intrusions_command_enabled=True)
        pattern = document["agents"]["watch"]["allowlist"][0]["argPattern"]
        for allowed in ("box1 status brk", "box.2 logs unit security-agent"):
            self.assertTrue(re.match(pattern, allowed), allowed)
        for refused in ("box1 security", "box.2 security x"):
            self.assertIsNone(re.match(pattern, refused), refused)

    def test_nothing_else_may_execute_once_main_is_restricted(self):
        document, _ = self.apply(restrict_main=True)
        self.assertEqual(document["defaults"]["security"], "deny")
        self.assertEqual(document["agents"]["*"]["allowlist"], [])

    def test_an_unrestricted_main_keeps_the_shared_rules(self):
        document, _ = self.apply(restrict_main=False)
        self.assertNotIn("defaults", document)
        self.assertEqual(document["agents"]["*"]["allowlist"], [{"pattern": "/bin/sh"}])
        self.assertEqual(document["agents"]["other"], {"security": "full"})


class PutFile(unittest.TestCase):
    def test_writes_once_then_reports_nothing(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "file")
            self.assertTrue(put_file.put(path, 0o600, b"a\n"))
            self.assertFalse(put_file.put(path, 0o600, b"a\n"))
            self.assertTrue(put_file.put(path, 0o640, b"a\n"))
            self.assertEqual((read(path), os.stat(path).st_mode & 0o7777), (b"a\n", 0o640))

    @unittest.skipUnless(shutil.which("ansible-playbook"), "ansible-playbook absent")
    def test_the_task_keeps_the_content_byte_for_byte(self):
        with tempfile.TemporaryDirectory() as folder:
            path, content = os.path.join(folder, "out"), "[Service]\nA={\"b\": 1}\n\n"
            variables = {"openclaw_put_file": os.path.join(ROLE, "files", "put-file.py"),
                         "openclaw_file_dest": path, "openclaw_file_content": content, "openclaw_file_mode": "0640"}
            self.assertRegex(run_tasks(folder, "put-file", variables), r"changed=1 ")
            self.assertEqual(read(path), content.encode())
            self.assertRegex(run_tasks(folder, "put-file", variables), r"changed=0 ")


def fake_key(letter):
    """Une fausse clé : l'en-tête commun, puis une ligne propre à la clé."""
    return (b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + b"H" * 70 + b"\n" + letter * 70
            + b"\n-----END OPENSSH PRIVATE KEY-----\n")


class SecretScan(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.home = os.path.join(self.folder.name, "admin")
        self.state = os.path.join(self.folder.name, "state")
        write(os.path.join(self.home, ".config", "fleetforge", "vault-pass"), b"FAKE-vault-pass\n")
        write(os.path.join(self.home, ".ssh", "id_fleet"), fake_key(b"A"))
        write(os.path.join(self.home, ".ssh", "id_openclaw"), fake_key(b"B"))
        write(os.path.join(self.state, "clean"), b"H" * 70 + b"\n" + b"B" * 70)

    def run_scan(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = scan_secrets.main([self.state, self.home])
        for secret in ("FAKE-vault-pass", "A" * 70):
            self.assertNotIn(secret, output.getvalue())
        return code, output.getvalue()

    def test_the_header_and_its_own_key_are_not_secrets_of_the_admin(self):
        self.assertEqual(self.run_scan()[0], 0)

    def test_a_key_quoted_in_a_transcript_and_a_password_in_a_database_are_found(self):
        write(os.path.join(self.state, "session.jsonl"), b'{"out":"' + b"A" * 70 + b'\\n"}')
        database = sqlite3.connect(os.path.join(self.state, "memory.sqlite"))
        database.execute("create table notes (body text)")
        database.execute("insert into notes values (?)", ("x" * 9000 + " FAKE-vault-pass",))
        database.commit()
        database.close()
        code, output = self.run_scan()
        self.assertEqual(code, 1)
        self.assertIn("SECRET IN memory.sqlite", output)
        self.assertIn("SECRET IN session.jsonl", output)

    def test_having_nothing_to_look_for_is_not_a_pass(self):
        shutil.rmtree(os.path.join(self.home, ".config"))
        os.remove(os.path.join(self.home, ".ssh", "id_fleet"))
        self.assertEqual(self.run_scan()[0], 2)


class MainAgentPolicy(unittest.TestCase):
    def test_an_explicit_tool_list_without_control_plane_nor_elevated_mode(self):
        with open(os.path.join(ROLE, "defaults", "main.yml"), encoding="utf-8") as handle:
            block = handle.read().split("\nopenclaw_main_agent_tools:", 1)[1]
        for expected in (r"profile: minimal", r"deny: \[gateway, group:automation, group:web\]", r"workspaceOnly: true",
                         r"elevated:\n\s+enabled: false", r"mode: allowlist",
                         r"allowWithinProvider: false\n\s+allowAcrossProviders: false",
                         r"broadcast:\n\s+enabled: false"):
            self.assertRegex(block, expected)
        self.assertNotIn("'group:web'", block, "l'agent lit les journaux du parc : pas d'accès web")

    def test_the_installer_is_pinned_and_checked_before_it_runs(self):
        with open(os.path.join(ROLE, "tasks", "main.yml"), encoding="utf-8") as handle:
            tasks = handle.read()
        self.assertNotRegex(tasks, r"curl[^\n]*\|\s*(ba)?sh\b")
        self.assertIn('checksum: "sha256:{{ item.value }}"', tasks)
        self.assertLess(tasks.index("checksum:"), tasks.index("--no-onboard"))


def role_blocks():
    """(fichier, texte sans commentaires) de chaque tâche des rôles d'OpenClaw et de la migration."""
    paths = [os.path.join(ROOT, "playbooks", "migrate-openclaw-user.yml")]
    for role in sorted(os.listdir(ROLES)):
        if role.startswith("openclaw-"):
            for kind in ("tasks", "handlers"):
                folder = os.path.join(ROLES, role, kind)
                if os.path.isdir(folder):
                    paths += [os.path.join(folder, name) for name in sorted(os.listdir(folder))]
    for path in paths:
        with open(path, encoding="utf-8") as handle:
            code = "\n".join(line for line in handle.read().splitlines() if not line.lstrip().startswith("#"))
        for block in re.split(r"(?m)^(?=\s*- name: )", code):
            yield os.path.relpath(path, ROOT), block


IN_HOME = re.compile(r"openclaw_(home|prefix|ssh_key|repo_dir|repo_index|watch_workspace)\b")
ROOT_WRITERS = re.compile(r"ansible\.builtin\.(copy|template|file|lineinfile|blockinfile|git|find|slurp|unarchive):"
                          r"|community\.crypto\.")


class DroppedCommand(unittest.TestCase):
    """Sans tube sur l'entrée standard, la commande descendue n'hérite pas du terminal du module."""

    def guards(self):
        for parts in (("openclaw-install", "defaults", "main.yml"), ("openclaw-remove", "tasks", "main.yml")):
            with open(os.path.join(ROLES, *parts), encoding="utf-8") as handle:
                found = re.search(r"setsid -w sh -c '([^']+)' sh\s+runuser -u ", handle.read())
            self.assertIsNotNone(found, parts)
            yield found.group(1)

    def probe(self, guard, **stdin):
        script = 'if [ -t 0 ]; then echo terminal; else printf "data:"; cat; fi'
        return subprocess.run(["sh", "-c", guard, "sh", "sh", "-c", script],
                              capture_output=True, text=True, timeout=20, **stdin).stdout

    def test_a_terminal_is_replaced_and_piped_data_still_arrives(self):
        for guard in self.guards():
            master, slave = os.openpty()
            try:
                self.assertEqual(self.probe(guard, stdin=slave), "data:")
            finally:
                os.close(master)
                os.close(slave)
            self.assertEqual(self.probe(guard, input="abc"), "data:abc")

    def test_no_task_drops_privilege_without_the_guard(self):
        for path, block in role_blocks():
            for line in block.splitlines():
                if "runuser" in line:
                    self.assertIn("exec </dev/null", block, path)


class UntrustedHome(unittest.TestCase):
    """Le compte d'OpenClaw n'est pas de confiance : Ansible croit ses modules, et root suivrait ses liens."""

    def test_no_module_ever_runs_as_the_account(self):
        for path, block in role_blocks():
            self.assertNotRegex(block, r"(?m)^\s*become_user:", path)

    def test_no_root_environment_points_python_at_the_account(self):
        for path, block in role_blocks():
            self.assertNotRegex(block, r"(?m)^\s+(HOME|PYTHON[A-Z]*):\s", path)
            self.assertNotRegex(block, r"(?m)^\s+chdir:", path)

    def test_root_neither_writes_nor_reads_files_in_the_account_home(self):
        for path, block in role_blocks():
            # La purge ne fait que retirer des noms précis ; la migration écrit dans un dossier neuf, sans processus.
            if "openclaw-purge" in path or path.endswith(("account.yml", "migrate-openclaw-user.yml")):
                continue
            if "playbook_dir" in block or not IN_HOME.search(block):
                continue
            self.assertIsNone(ROOT_WRITERS.search(block), f"{path}: {block.strip().splitlines()[0]}")
            if "ansible.builtin.command:" in block:
                self.assertIn("openclaw_as_user", block, f"{path}: {block.strip().splitlines()[0]}")

    def test_the_migrated_state_is_scanned_before_it_changes_hands_and_rewritten_as_the_account(self):
        with open(os.path.join(ROOT, "playbooks", "migrate-openclaw-user.yml"), encoding="utf-8") as handle:
            text = handle.read()
        order = [text.index(marker) for marker in (
            "pkill -KILL", "argv: [mktemp", "argv: [rsync", "scan_secrets.py", "argv: [chown",
            "mv -T -- {{ openclaw_new_home", "rehome_state.py')", "--client-credentials", "argv: [mv")]
        self.assertEqual(order, sorted(order))
        self.assertRegex(text, r"openclaw_as_user \}\} python3 -I -")

    def test_the_migration_writes_only_in_the_staging_home(self):
        path = os.path.join(ROOT, "playbooks", "migrate-openclaw-user.yml")
        with open(path, encoding="utf-8") as handle:
            blocks = re.split(r"(?m)^(?=\s*- name: )", handle.read())
        writers = [block for block in blocks
                   if ROOT_WRITERS.search(block) or re.search(r"argv: \[(rsync|cp|chown),", block)]
        self.assertGreaterEqual(len(writers), 5)
        for block in writers:
            self.assertIn("openclaw_new_home", block)
            self.assertNotIn("openclaw_home }}/", block)

    def test_the_root_probe_never_follows_a_link_of_the_account(self):
        check = os.path.join(ROLES, "openclaw-monitoring", "templates", "check.json.j2")
        with open(check, encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("iflag=nofollow,nonblock bs=64k count=1", text)
        self.assertIn("grep -E", text)


if __name__ == "__main__":
    unittest.main()
