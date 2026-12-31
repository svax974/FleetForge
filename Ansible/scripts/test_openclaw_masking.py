"""Journaux lus par l'agent : adresses publiques et noms de comptes masqués avant le modèle.

Le vrai filtre, et `fleet-ssh` tel qu'Ansible le pose, avec un faux ssh.

    python3 -I scripts/test_openclaw_masking.py
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPTS)
sys.dont_write_bytecode = True

from test_openclaw_alerts import script  # noqa: E402

ROLE = os.path.abspath(os.path.join(SCRIPTS, "..", "playbooks", "roles", "openclaw-install"))
FILTER = os.path.join(ROLE, "files", "fleet-mask.py")


class Filter(unittest.TestCase):
    def mask(self, text):
        with tempfile.TemporaryDirectory() as folder:
            conf = os.path.join(folder, "conf.json")
            with open(conf, "w", encoding="utf-8") as handle:
                json.dump({"names": {"51.83.1.2": "proxy1", "2a01:4f8::7": "brk2"}, "accounts": ["opsuser"]}, handle)
            result = subprocess.run([sys.executable, "-I", FILTER, conf], input=text, capture_output=True, text=True,
                                    timeout=30, check=True)
        return result.stdout.rstrip("\n")

    def test_public_addresses_are_masked_and_the_fleet_ones_named(self):
        for line, expected in (
                ("from 8.8.4.4 port 22", "from [IP] port 22"),
                ("SRC=8.8.4.4 DST=51.83.1.2 DPT=22", "SRC=[IP] DST=[proxy1] DPT=22"),
                ("dial tcp 51.83.1.2:5432: refused", "dial tcp [proxy1]:5432: refused"),
                ("client 2a01:4f8:c0c::1 closed", "client [IP] closed"),
                ("peer [2a01:4f8::7]:8333", "peer [[brk2]]:8333"),
                ("addr:2a01:4f8:c0c::1", "addr:[IP]"),
                ("rhost=2a01:4f8:c0c::1: refused", "rhost=[IP]: refused"),
                ("v4 ::ffff:8.8.4.4 seen.", "v4 ::ffff:[IP] seen."),
                ("node:2a01:4f8:c0c::1 ip6:2a01:4f8::2", "node:[IP] ip6:[IP]"),
                ("to 2a01:4f8:c0c::1:51234 dropped", "to [IP] dropped"),
                ("cut at 2a01:4f8:c0c:12:aabb", "cut at [IP]"),
                ("flow 2a01:4f8::1.443 > 8.8.4.4.53413", "flow [IP].443 > [IP].53413"),
                ("lease 008.008.004.004 ok", "lease [IP] ok"),
                ("blocked 8.8.4.4.", "blocked [IP]."),
                ("22/tcp    ALLOW IN    8.8.4.0/24    # ssh", "22/tcp    ALLOW IN    [IP]/24    # ssh"),
                ("-A DOCKER-USER -s 51.83.1.2/32 -p tcp --dport 6379 -j RETURN", "-A DOCKER-USER -s [proxy1]/32 -p tcp --dport 6379 -j RETURN")):
            self.assertEqual(self.mask(line), expected)

    def test_private_addresses_and_what_only_looks_like_one_stay(self):
        for line in ("10.0.0.5 172.18.0.3 192.168.177.4 127.0.0.1 fe80::1 ::1 0.0.0.0",
                     "2026-12-31T08:00:00+01:00 box kernel: Add::add at bitcoind::net::peer",
                     "MAC=fa:16:3e:1a:2b:3c:4d:5e:6f:70:81:92:08:00 pci 0000:00:1f.2",
                     "version 6.8.0-45 image v1.2.3 uid=1000",
                     '[31/Dec/2026:08:00:00 +0100] "GET /" 200 oid 1.3.6.1.4.1 fe80::2a01:4ff:fe12:3456'):
            self.assertEqual(self.mask(line), line)

    def test_people_and_guessed_names_are_masked_wherever_a_session_names_them(self):
        lines = (
            "Accepted publickey for jsmith from 8.8.4.4 port 5 ssh2",
            "Failed password for invalid user jsmith from 8.8.4.4 port 5",
            "Invalid user My Secret Pw! from 8.8.4.4 port 5",
            "Disconnected from user jsmith 8.8.4.4 port 5",
            "Connection closed by authenticating user jsmith 8.8.4.4 port 5 [preauth]",
            "Disconnecting invalid user jsmith 8.8.4.4 port 5: Too many authentication failures",
            "error: maximum authentication attempts exceeded for jsmith from 8.8.4.4 port 5",
            "pam_unix(sshd:session): session opened for user jsmith(uid=1005) by jsmith(uid=0)",
            "pam_unix(sshd:auth): authentication failure; logname= uid=0 ruser= rhost=8.8.4.4  user=jsmith",
            "sudo:   jsmith : TTY=pts/0 ; PWD=/home/jsmith ; USER=root ; COMMAND=/bin/ls",
            "    12  2026-12-31T08:00:00+01:00 box sudo[9]:    jsmith : user NOT in sudoers ; TTY=pts/0",
            "useradd[3]: new user: name=jsmith, UID=1005, home=/home/jsmith",
            "usermod[3]: add 'jsmith' to group 'docker'",
            "userdel[3]: delete user 'jsmith'",
            "systemd-logind[1]: New session 5 of user jsmith.",
            "CRON[9]: (jsmith) CMD (true)",
            "su: (to root) jsmith on pts/0",
            'FATAL: password authentication failed for user "jsmith"',
            "User jsmith from 8.8.4.4 not allowed because not listed in AllowUsers",
            "postfix: sasl_username=jsmith",
            "sudo[9]:   jsmith : a password is required ; TTY=unknown ; PWD=/tmp",
            "sudo[9]:   jsmith : sorry, you must have a tty to run sudo",
            "sudo: pam_unix(sudo:auth): auth could not identify password for [jsmith]",
            "sshd: error: PAM: User account has expired for jsmith from 8.8.4.4",
            "systemd[1]: Started session-5.scope - Session 5 of User jsmith.",
            "groupadd[3]: group added to /etc/group: name=jsmith, GID=1005",
            "userdel[3]: removed group 'jsmith' owned by 'jsmith'",
            "gpasswd[3]: delete 'jsmith' from group 'docker'",
            "usermod[3]: change user 'jsmith' shell from '/bin/sh' to '/bin/bash'",
            "usermod[3]: unlock user 'jsmith' password",
            "chage[3]: changed password expiry for jsmith",
            "passwd[3]: password for 'jsmith' changed by 'root'",
            "gpasswd[3]: user jsmith added by root to group docker",
            "su: (to jsmith) root on pts/0",
            "cron[8]: (jsmith) RELOAD (crontabs/jsmith)",
            "crontab[8]: (jsmith) LIST (jsmith)",
            "sshd: User jsmith not allowed because shell /bin/x does not exist",
            "sshd: Authentication tried for jsmith with correct key but not from a permitted host",
            "dovecot: imap-login: Disconnected: user=<jsmith>, method=PLAIN",
            "postfix/pickup[2]: 4A: uid=1000 from=<jsmith>",
            '8.8.4.4 - jsmith [31/Dec/2026:08:00:00 +0100] "GET /admin"',
            "postgres[4]: [4] jsmith@shop ERROR: permission denied",
        )
        for line in lines:
            masked = self.mask(line)
            for leaked in ("jsmith", "Secret", "8.8.4.4"):
                self.assertNotIn(leaked, masked, line)
            self.assertIn("[compte]", masked, line)

    def test_an_unknown_account_stays_told_apart_from_a_real_one(self):
        self.assertEqual(self.mask("Failed password for invalid user jsmith from 8.8.4.4 port 5"),
                         "Failed password for invalid user [compte] from [IP] port 5")
        self.assertEqual(self.mask("Failed password for jsmith from 8.8.4.4 port 5"),
                         "Failed password for [compte] from [IP] port 5")

    def test_service_accounts_stay_readable(self):
        for line in ("session opened for user root(uid=0) by srvc(uid=1000)",
                     "Failed password for root from [IP] port 5",
                     "sudo:   opsuser : TTY=pts/0 ; USER=root",
                     "New session 5 of user systemd-network.",
                     "Accepted publickey for openclaw-ro from [IP] port 5"):
            self.assertEqual(self.mask(line), line)


@unittest.skipUnless(shutil.which("ansible-playbook"), "ansible-playbook absent")
class FleetSsh(unittest.TestCase):
    """`fleet-ssh` posé avec le masquage, devant un faux ssh qui rend toujours la même ligne."""

    SSH = """#!/bin/sh
echo "# 1 ligne(s) retenue(s) sur 1, 1 motif(s), 1 affiché(s)"
echo "     3  Accepted publickey for jsmith from 8.8.4.4 port 5"
echo "boom" >&2
exit ${FAKE_STATUS:-0}
"""

    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.folder = folder.name
        tasks = "".join(f"""
    - ansible.builtin.template:
        src: {ROLE}/templates/{name}
        dest: {cls.folder}/{dest}""" for name, dest in (("fleet-ssh.j2", "fleet-ssh"), ("fleet-mask.json.j2", "mask.json")))
        play = os.path.join(cls.folder, "play.yml")
        with open(play, "w", encoding="utf-8") as handle:
            handle.write("- hosts: localhost\n  gather_facts: false\n  tasks:" + tasks + "\n")
        hosts = os.path.join(cls.folder, "hosts.ini")
        with open(hosts, "w", encoding="utf-8") as handle:
            handle.write("localhost ansible_connection=local\nweb ansible_host=51.83.1.2\ndb ansible_host=51.83.1.3\n")
        variables = {"openclaw_fleet_hosts": ["db", "web"], "openclaw_fleet_ssh_config": "/dev/null",
                     "openclaw_fleet_mask": FILTER, "openclaw_fleet_mask_config": f"{cls.folder}/mask.json",
                     "openclaw_mask_journal_identities": True, "openclaw_intrusions_command_enabled": False,
                     "remote_username": "opsuser", "openclaw_watch_agent": "watch"}
        result = subprocess.run(["ansible-playbook", "-i", hosts, play, "-e", json.dumps(variables)],
                                env=dict(os.environ, OBJC_DISABLE_INITIALIZE_FORK_SAFETY="YES"),
                                capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise AssertionError(result.stdout[-2000:] + result.stderr[-2000:])
        script(os.path.join(cls.folder, "ssh"), cls.SSH)

    def fleet_ssh(self, *args, status=0, mask=FILTER):
        with open(os.path.join(self.folder, "fleet-ssh"), encoding="utf-8") as handle:
            text = handle.read().replace("/usr/bin/ssh", os.path.join(self.folder, "ssh")).replace(FILTER, mask)
        path = os.path.join(self.folder, "fleet-ssh.test")
        script(path, text)
        return subprocess.run([path, *args], env=dict(os.environ, FAKE_STATUS=str(status)),
                              capture_output=True, text=True, timeout=30)

    def test_the_journals_are_masked_and_keep_their_header_and_errors(self):
        for args in (["logs", "journal", "1h"], ["logs", "unit", "ssh"], ["logs", "docker", "web"], ["logs journal"]):
            result = self.fleet_ssh("web", *args)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines(),
                             ["# 1 ligne(s) retenue(s) sur 1, 1 motif(s), 1 affiché(s)",
                              "     3  Accepted publickey for [compte] from [IP] port 5"])
            self.assertEqual(result.stderr, "boom\n")

    def test_only_the_verbs_without_journal_pass_untouched(self):
        for verb in ("status", "ports", "containers", "alerts"):
            self.assertIn("jsmith", self.fleet_ssh("web", verb).stdout, verb)
        for args in ([], ["firewall"], ["Logs"], ["anything"], ["\nstatus"], ["status\rlogs"]):
            self.assertNotIn("jsmith", self.fleet_ssh("web", *args).stdout, args)

    def test_a_failed_read_still_fails_and_a_broken_filter_shows_nothing(self):
        self.assertEqual(self.fleet_ssh("web", "logs", "journal", status=1).returncode, 1)
        result = self.fleet_ssh("web", "logs", "journal", mask="/nonexistent")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_the_fleet_machines_are_listed_by_address(self):
        with open(os.path.join(self.folder, "mask.json"), encoding="utf-8") as handle:
            self.assertEqual(json.load(handle), {"names": {"51.83.1.2": "web", "51.83.1.3": "db"}, "accounts": ["opsuser"]})


if __name__ == "__main__":
    unittest.main()
