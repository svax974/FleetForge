#!/usr/bin/env python3
# FleetForge
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
"""Local tests only: fake journalctl, /proc, /etc and logs in a temporary directory; no host, no root."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
ROLES = ROOT / "playbooks/roles"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


with mock.patch("sys.dont_write_bytecode", True):
    iw = load("intrusion_watch", ROLES / "intrusion-watch-install/files/intrusion-watch.py")
    gate = load("ro_gate", ROLES / "readonly-user-install/files/ro-gate.py")

# Fake journalctl: entries in <dir>/journal.json, cursor = index; honours --after-cursor, --since=@ and matches.
FAKE_JOURNALCTL = r"""#!/usr/bin/env python3
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
if os.path.exists(os.path.join(here, "fail")):
    sys.exit(1)
args, matches, after, since = sys.argv[1:], {}, None, None
for a in args:
    if a.startswith("--after-cursor="): after = int(a.split("=", 1)[1][1:])
    elif a.startswith("--since=@"): since = float(a.split("@", 1)[1])
    elif "=" in a and not a.startswith("-"):
        k, v = a.split("=", 1); matches.setdefault(k, set()).add(v)
for i, e in enumerate(json.load(open(os.path.join(here, "journal.json")))):
    if any(e.get(k) not in v for k, v in matches.items()): continue
    if after is not None and i <= after: continue
    if since is not None and e["ts"] < since: continue
    print(json.dumps({"__CURSOR": "c%d" % i, "__REALTIME_TIMESTAMP": str(int(e["ts"] * 1e6)), "MESSAGE": e["MESSAGE"]}))
"""

NOW = 1_800_000_000.0
KEY_A = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA a@host"
KEY_B = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB b@host"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="iwatch-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for directory in ("state", "text", "journal", "nginx", "home/alice/.ssh", "sudoers.d", "proc/net", "proc/10/fd"):
            (self.tmp / directory).mkdir(parents=True)
        self.journal = []
        self.save_journal()
        self.write("journalctl", FAKE_JOURNALCTL, 0o755)
        for name in ("sshd", "ufw", "nginx-bin", "f2b"):
            self.write(name, "")
        self.write("ufw.conf", "ENABLED=yes\nLOGLEVEL=low\n")
        self.write("fail2ban.log", "")
        self.write("nginx/access.log", "")
        self.write("passwd", "root:x:0:0::%s/home/root:/bin/bash\nalice:x:1000:1000::%s/home/alice:/bin/bash\n"
                             "www-data:x:33:33::/nonexistent:/usr/sbin/nologin\n" % (self.tmp, self.tmp))
        self.write("group", "sudo:x:27:alice\ndocker:x:999:\n")
        self.write("sudoers", "root ALL=(ALL:ALL) ALL\n")
        self.write("home/alice/.ssh/authorized_keys", KEY_A + "\n")
        self.listen([(22, "1", "00000000")])
        self.process("sshd")
        t = lambda name: str(self.tmp / name)
        self.write("config.json", json.dumps({
            "known_sources": ["203.0.113.5", "10.8.0.0/16", "2001:db8:aaaa::/48"],
            "paths": {"state_dir": t("state"), "textfile_dir": t("text"), "journalctl": t("journalctl"),
                      "journal_dirs": [t("journal")], "sshd": t("sshd"), "ufw": t("ufw"), "ufw_conf": t("ufw.conf"),
                      "fail2ban_client": t("f2b"), "fail2ban_log": t("fail2ban.log"), "nginx": t("nginx-bin"),
                      "nginx_log_dir": t("nginx"), "nginx_sync_log_dir": t("nginx-sync"), "passwd": t("passwd"),
                      "group": t("group"), "sudoers": t("sudoers"), "sudoers_dir": t("sudoers.d"), "proc": t("proc"),
                      "website_root": t("site"), "website_state_dir": t("site-state")}}))
        self.cfg = iw.load_config(t("config.json"))
        self.now = NOW

    def write(self, name, content, mode=0o644, append=False):
        path = self.tmp / name
        with open(path, "a" if append else "w", encoding="utf-8") as handle:
            handle.write(content)
        path.chmod(mode)

    def save_journal(self):
        (self.tmp / "journal.json").write_text(json.dumps(self.journal))

    def log(self, message, identifier="sshd-session", uid="0", transport="syslog", offset=1.0):
        self.journal.append({"MESSAGE": message, "SYSLOG_IDENTIFIER": identifier, "_UID": uid,
                             "_TRANSPORT": transport, "ts": self.now + offset})
        self.save_journal()

    def kernel(self, message):
        self.log(message, identifier="kernel", transport="kernel")

    def listen(self, sockets):
        lines = ["  sl local_address rem_address st tx rx tr tm retr uid timeout inode"]
        for port, inode, address in sockets:
            lines.append("  0: %s:%04X 00000000:0000 0A 0:0 0:0 0 0 0 %s 1" % (address, port, inode))
        self.write("proc/net/tcp", "\n".join(lines) + "\n")

    def process(self, name, inode="1", pid=10, started=100):
        (self.tmp / ("proc/%d/fd" % pid)).mkdir(parents=True, exist_ok=True)
        self.write("proc/%d/comm" % pid, name + "\n")
        # Champ 22 de /proc/PID/stat : le départ. Le nom (champ 2) peut contenir espaces et parenthèses.
        self.write("proc/%d/stat" % pid, "%d (a) b (%s) S %s%d 0\n" % (pid, name, "0 " * 18, started))
        link = self.tmp / ("proc/%d/fd/3" % pid)
        if link.is_symlink():
            link.unlink()
        link.symlink_to("socket:[%s]" % inode)

    def run_watch(self, **kwargs):
        self.now += 300
        with contextlib.redirect_stderr(io.StringIO()) as err:
            state = iw.run(self.cfg, now=self.now, **kwargs)
        self.stderr = err.getvalue()
        return state

    def prom(self):
        values = {}
        for line in (self.tmp / "text/intrusion_watch.prom").read_text().splitlines():
            if not line.startswith("#"):
                name, value = line.rsplit(" ", 1)
                values[name] = float(value)
        return values

    def attempts(self, category):
        return self.prom().get('intrusion_attempts_total{category="%s"}' % category)

    def findings(self, kind):
        return self.prom()['intrusion_findings{kind="%s"}' % kind]

    def ok(self, source):
        return self.prom().get('intrusion_watch_source_ok{source="%s"}' % source)


class Output(Base):
    def test_first_run_is_silent_and_publishes_the_contract(self):
        state = self.run_watch()
        prom = self.prom()
        self.assertEqual(sorted(k for k in prom if k.startswith("intrusion_findings")),
                         sorted('intrusion_findings{kind="%s"}' % k for k in iw.KINDS))
        self.assertTrue(all(prom['intrusion_findings{kind="%s"}' % k] == 0 for k in iw.KINDS))
        self.assertEqual(prom["intrusion_watch_since_timestamp_seconds"], int(state["since"]))
        self.assertEqual(prom["intrusion_watch_last_success_timestamp_seconds"], int(self.now))
        for source in ("ssh", "firewall", "fail2ban", "web"):
            self.assertEqual(self.ok(source), 1, source)
        for category in ("ssh", "firewall", "web", "ban"):
            self.assertEqual(self.attempts(category), 0, category)
        self.assertEqual(stat.S_IMODE(os.stat(self.tmp / "state").st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(self.tmp / "state/state.json").st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.tmp / "text/intrusion_watch.prom").st_mode), 0o644)
        self.assertEqual([p.name for p in (self.tmp / "text").iterdir()], ["intrusion_watch.prom"])

    def test_absent_services_publish_no_source(self):
        (self.tmp / "nginx-bin").unlink()
        (self.tmp / "f2b").unlink()
        self.run_watch()
        self.assertIsNone(self.ok("web"))
        self.assertIsNone(self.ok("fail2ban"))
        self.assertIsNone(self.attempts("ban"))

    def test_hostname_in_known_sources_is_refused(self):
        self.write("bad.json", json.dumps({"known_sources": ["vpn.example.org"]}))
        with self.assertRaises(SystemExit) as caught:
            iw.load_config(str(self.tmp / "bad.json"))
        self.assertIn("vpn.example.org", str(caught.exception))


class Ssh(Base):
    def test_one_attempt_per_connection_both_sshd_names_and_ipv6(self):
        self.run_watch()
        self.log("Invalid user bob from 198.51.100.7 port 4000", "sshd")
        self.log("Failed password for invalid user bob from 198.51.100.7 port 4000 ssh2", "sshd")
        self.log("Connection closed by invalid user bob 198.51.100.7 port 4000 [preauth]", "sshd")
        self.log("Failed password for root from 2001:db8::1 port 4001 ssh2", "sshd-session")
        self.log("Connection closed by 198.51.100.8 port 4002 [preauth]", "sshd-session")
        self.log("banner exchange: Connection from 198.51.100.9 port 4003: invalid format", "sshd-auth")
        self.log("Failed password for root from 198.51.100.66 port 1 ssh2", uid="1000")  # forged with `logger`
        state = self.run_watch()
        self.assertEqual(self.attempts("ssh"), 4)
        bucket = list(state["tops"].values())[0]
        self.assertEqual(bucket["users"], {"root": 1})
        self.assertEqual(bucket["other_users"], 1)  # "bob" neither exists nor is common: not kept
        self.assertNotIn("bob", (self.tmp / "state/state.json").read_text())

    def test_cursor_neither_double_counts_nor_misses(self):
        self.run_watch()
        self.log("Failed password for root from 198.51.100.7 port 1 ssh2")
        self.run_watch()
        self.run_watch()
        self.assertEqual(self.attempts("ssh"), 1)
        self.log("Failed password for root from 198.51.100.7 port 2 ssh2")
        self.run_watch()
        self.assertEqual(self.attempts("ssh"), 2)

    def test_hostile_username_cannot_pose_as_a_known_source(self):
        self.run_watch()
        self.log("Failed password for invalid user x from 203.0.113.5 port 1 ssh2 from 198.51.100.7 port 9 ssh2")
        self.log("Invalid user Accepted password for root from 8.8.8.8 port 1 ssh2 from 198.51.100.7 port 10")
        self.log("Invalid user " + "A" * 5000)
        state = self.run_watch()
        self.assertEqual(self.attempts("ssh"), 3)
        self.assertEqual(list(list(state["tops"].values())[0]["ips"]), ["198.51.100.7"])
        self.assertEqual(self.findings("ssh_login_unknown_source"), 0)

    def test_login_from_unknown_source_is_held_until_a_human_clears_it(self):
        self.run_watch()
        self.log("Accepted publickey for alice from 10.8.1.2 port 1 ssh2: ED25519 SHA256:x")
        self.log("Accepted publickey for alice from ::ffff:203.0.113.5 port 2 ssh2")
        self.log("Accepted publickey for alice from 2001:db8:aaaa::9 port 3 ssh2")
        self.run_watch()
        self.assertEqual(self.findings("ssh_login_unknown_source"), 0)
        self.log("Accepted password for alice from 198.51.100.7 port 4 ssh2")
        self.run_watch()
        self.assertEqual(self.findings("ssh_login_unknown_source"), 1)
        self.now += 40 * 86400
        self.run_watch()
        self.assertEqual(self.findings("ssh_login_unknown_source"), 1)
        self.run_watch(clear=True)
        self.log("Accepted password for alice from 198.51.100.7 port 5 ssh2")
        self.run_watch()
        self.assertEqual(self.findings("ssh_login_unknown_source"), 0)

    def test_login_findings_are_bounded(self):
        self.run_watch()
        for i in range(iw.MAX_FINDINGS + 50):
            self.log("Accepted password for alice from 198.51.%d.%d port 1 ssh2" % (i // 200, i % 200 + 1))
        self.run_watch()
        self.assertEqual(self.findings("ssh_login_unknown_source"), iw.MAX_FINDINGS + 1)

    def test_unreadable_journal_is_flagged_and_other_sources_survive(self):
        self.run_watch()
        self.write("fail", "")
        self.write("nginx/access.log", '198.51.100.7 - - [x] "GET /.env HTTP/1.1" 404 1 "-" "-"\n', append=True)
        self.log("Failed password for root from 198.51.100.7 port 1 ssh2")
        self.run_watch()
        self.assertEqual((self.ok("ssh"), self.ok("firewall"), self.ok("web")), (0, 0, 1))
        self.assertEqual(self.attempts("web"), 1)
        (self.tmp / "fail").unlink()
        self.run_watch()  # nothing lost once readable again
        self.assertEqual((self.ok("ssh"), self.attempts("ssh")), (1, 1))


class Firewall(Base):
    def test_a_login_from_a_fleet_machine_is_a_finding_unless_the_fleet_is_trusted(self):
        for known, expected in ((["203.0.113.5"], ["alice 192.0.2.7"]), (["203.0.113.5", "192.0.2.7"], [])):
            with self.subTest(known=known):
                raw = json.loads((self.tmp / "config.json").read_text())
                raw.update(known_sources=known, probe_sources=["192.0.2.7"])
                self.write("fleet.json", json.dumps(raw))
                cfg, state = iw.load_config(str(self.tmp / "fleet.json")), iw.new_state(NOW)
                for source in ("192.0.2.7", "203.0.113.5"):
                    iw.ssh_message(cfg, state, set(), f"Accepted publickey for alice from {source} port 4242 ssh2: x", NOW)
                self.assertEqual(sorted(state["findings"][iw.LOGIN_KIND]), expected)
                before = json.dumps(state["counters"])
                iw.ssh_message(cfg, state, set(), "Connection closed by 192.0.2.7 port 4243", NOW)
                iw.kernel_message(cfg, state, "[UFW BLOCK] IN=eth0 SRC=192.0.2.7 DST=198.51.100.1 PROTO=TCP", NOW)
                self.assertEqual(json.dumps(state["counters"]), before)

    def test_blocks_without_multicast_broadcast_or_known_sources(self):
        self.run_watch()
        block = "[UFW BLOCK] IN=eth0 OUT= MAC=%s SRC=%s DST=%s LEN=40 PROTO=TCP SPT=1 DPT=23"
        unicast = "aa:bb:cc:dd:ee:ff:11:22:33:44:55:66:08:00"
        self.kernel(block % (unicast, "198.51.100.7", "192.0.2.1"))
        self.kernel(block % (unicast, "2001:0db8:0000:0000:0000:0000:0000:0001", "2001:0db8:0000:0000:0000:0000:0000:0002"))
        self.kernel(block % (unicast, "203.0.113.5", "192.0.2.1"))
        self.kernel(block % (unicast, "198.51.100.7", "224.0.0.1"))
        self.kernel(block % (unicast, "198.51.100.7", "255.255.255.255"))
        self.kernel(block % ("ff:ff:ff:ff:ff:ff:11:22:33:44:55:66:08:00", "198.51.100.7", "192.0.2.255"))
        self.kernel("[UFW ALLOW] IN=eth0 SRC=198.51.100.7 DST=192.0.2.1")
        self.run_watch()
        self.assertEqual(self.attempts("firewall"), 2)

    def test_logging_off_is_not_zero_attempts(self):
        self.write("ufw.conf", "ENABLED=yes\nLOGLEVEL=off\n")
        self.run_watch()
        self.assertEqual(self.ok("firewall"), 0)


class Files(Base):
    PROBE = '198.51.100.7 - - [x] "GET %s HTTP/1.1" %d 1 "-" "-"\n'

    def test_probe_list_and_status(self):
        self.run_watch()
        for path, status in (("/.env", 404), ("/a/.git/config", 403), ("/%2e%2e/%2e%2e/etc/passwd", 400),
                             ("/vendor/phpunit/x", 404), ("/wp-login.php", 200), ("/xmlrpc.php", 403),
                             ("/environment", 404), ("/index.html", 404), ("/.env", 301),
                             ("/wp-json/batch/v1", 410), ("/index.php?rest_route=/batch/v1", 410), ("/wp-json/wp/v2/posts", 410)):
            self.write("nginx/access.log", self.PROBE % (path, status), append=True)
        self.write("nginx/access.log", '203.0.113.5 - - [x] "GET /.env HTTP/1.1" 404 1\n', append=True)
        self.write("nginx/access.log", "garbage " * 20000 + "\n", append=True)
        self.write("nginx/cf-aop-x.log", self.PROBE % ("/.env", 404))
        self.run_watch()
        self.assertEqual(self.attempts("web"), 7)

    def test_rotation_truncation_and_partial_line(self):
        self.write("nginx/access.log", self.PROBE % ("/.env", 404))  # history before install
        self.run_watch()
        self.assertEqual(self.attempts("web"), 0)
        line = self.PROBE % ("/.env", 404)
        self.write("nginx/access.log", line + line[:20], append=True)
        self.run_watch()
        self.assertEqual(self.attempts("web"), 1)
        self.write("nginx/access.log", line[20:] + line, append=True)  # written before the rotation
        os.rename(self.tmp / "nginx/access.log", self.tmp / "nginx/access.log.1")
        self.write("nginx/access.log", line)
        self.run_watch()
        self.assertEqual(self.attempts("web"), 4)
        self.write("nginx/access.log", line)  # rewritten in place (copytruncate), seen by its head
        self.write("nginx/access.log", self.PROBE % ("/.git/x", 404))
        self.run_watch()
        self.assertEqual(self.attempts("web"), 5)

    def test_bans(self):
        self.run_watch()
        prefix = "2026-12-25 10:00:00,123 fail2ban.actions        [1]: NOTICE  [sshd] "
        for tail in ("Ban 198.51.100.7", "Unban 198.51.100.7", "Restore Ban 198.51.100.7", "Ban 2001:db8::5"):
            self.write("fail2ban.log", prefix + tail + "\n", append=True)
        self.run_watch()
        self.assertEqual(self.attempts("ban"), 2)

    def test_unreadable_log_is_flagged(self):
        self.run_watch()
        (self.tmp / "fail2ban.log").unlink()
        (self.tmp / "nginx/access.log").unlink()
        (self.tmp / "nginx/access.log").mkdir()
        self.run_watch()
        self.assertEqual((self.ok("fail2ban"), self.ok("web"), self.ok("ssh")), (0, 0, 1))


class State(Base):
    def test_accounts_privileges_keys_and_ports(self):
        self.run_watch()
        self.write("passwd", "eve:x:0:1001::/nonexistent:/bin/sh\n", append=True)
        self.write("group", "sudo:x:27:alice\ndocker:x:999:eve\n")
        self.write("sudoers.d/eve", "eve ALL=(ALL) NOPASSWD:ALL\n")
        self.write("home/alice/.ssh/authorized_keys", 'command="ssh-ed25519 AAAA" ' + KEY_B + "\n" + KEY_A + "\n")
        self.listen([(22, "1", "00000000"), (4444, "2", "00000000"), (5000, "3", "0100007F")])
        state = self.run_watch()
        self.assertEqual(self.findings("new_account"), 2)  # login shell and uid 0
        self.assertEqual(self.findings("new_privilege"), 2)  # docker group and sudoers file
        self.assertEqual(self.findings("authorized_keys_changed"), 1)
        self.assertEqual(self.findings("new_listening_port"), 1)  # loopback ignored
        self.assertNotIn("AAAAC3NzaC1lZDI1NTE5", (self.tmp / "state/state.json").read_text())
        self.assertEqual(len(state["findings"]["new_account"]), 2)

    def test_finding_survives_time_and_removal_and_a_return_alerts_again(self):
        self.run_watch()
        self.write("home/alice/.ssh/authorized_keys", KEY_B + "\n", append=True)
        self.run_watch()
        self.write("home/alice/.ssh/authorized_keys", KEY_A + "\n")
        self.now += 40 * 86400
        self.run_watch()
        self.assertEqual(self.findings("authorized_keys_changed"), 1)
        self.run_watch(clear=True)
        self.run_watch()
        self.assertEqual(self.findings("authorized_keys_changed"), 0)
        self.write("home/alice/.ssh/authorized_keys", KEY_B + "\n", append=True)
        self.run_watch()
        self.assertEqual(self.findings("authorized_keys_changed"), 1)

    def test_restarting_service_is_not_a_new_port(self):
        self.run_watch()
        self.listen([])
        self.run_watch()
        self.listen([(22, "1", "00000000")])
        self.run_watch()
        self.assertEqual(self.findings("new_listening_port"), 0)

    def test_a_shared_socket_is_named_after_the_process_that_opened_it(self):
        # Postfix après rebouclage des PID : le fils (smtpd) a un numéro plus petit que son parent (master).
        self.listen([(25, "1", "00000000")])
        self.process("master", pid=3862538, started=100)
        (self.tmp / "proc/10/fd/3").unlink()
        real = os.listdir

        def in_pid_order(path="."):  # /proc rend les PID en ordre croissant, un répertoire ordinaire non
            return sorted(real(path), key=lambda n: (0, int(n), "") if n.isdigit() else (1, 0, n))

        with mock.patch.object(iw.os, "listdir", in_pid_order):
            self.run_watch()
            self.process("smtpd", pid=1892, started=5000)
            self.run_watch()
        self.assertEqual(self.findings("new_listening_port"), 0)

    def test_a_socket_held_only_by_a_new_process_is_still_reported(self):
        self.listen([(25, "1", "00000000")])
        self.process("master", started=100)
        self.run_watch()
        self.listen([(25, "1", "00000000"), (4444, "2", "00000000")])
        self.process("backdoor", inode="2", pid=11, started=5000)
        self.run_watch()
        self.assertEqual(self.findings("new_listening_port"), 1)

    def test_accept_keeps_recorded_findings_and_clear_erases_them(self):
        self.run_watch()
        self.write("home/alice/.ssh/authorized_keys", KEY_B + "\n", append=True)
        self.run_watch()
        self.run_watch(before=True)
        self.write("sudoers.d/ro", "x\n")
        (self.tmp / "home/root/.ssh").mkdir(parents=True)
        self.write("home/root/.ssh/authorized_keys", KEY_A + "\n")
        self.run_watch(accept="authorized_keys_changed")  # root's key adopted, alice's finding kept
        self.run_watch()
        self.assertEqual(self.findings("authorized_keys_changed"), 1)
        self.assertEqual(self.findings("new_privilege"), 1)  # other kind not accepted
        self.write("passwd", "eve:x:1001:1001::/nonexistent:/bin/sh\n", append=True)
        self.run_watch(clear=True)  # not yet reported: not adopted by --clear alone
        self.assertEqual(self.findings("new_privilege"), 0)
        self.run_watch()
        self.assertEqual((self.findings("new_account"), self.findings("new_privilege"),
                          self.findings("authorized_keys_changed")), (1, 0, 0))
        self.run_watch(clear=True)
        self.run_watch()
        self.assertEqual(sum(self.findings(k) for k in iw.KINDS), 0)

    def test_overflow_is_counted_and_never_silently_adopted(self):
        self.run_watch()
        for i in range(iw.MAX_FINDINGS + 20):
            self.write("sudoers.d/f%d" % i, str(i))
        self.run_watch()
        self.assertEqual(self.findings("new_privilege"), iw.MAX_FINDINGS + 20)
        with self.assertRaises(SystemExit):  # not all of them were ever told
            self.run_watch(accept="new_privilege")
        self.run_watch(clear=True)
        self.run_watch()
        self.assertEqual(self.findings("new_privilege"), 20)

    def test_failed_state_read_freezes_last_success(self):
        self.run_watch()
        first = self.prom()["intrusion_watch_last_success_timestamp_seconds"]
        (self.tmp / "group").unlink()
        self.run_watch()
        self.assertEqual(self.prom()["intrusion_watch_last_success_timestamp_seconds"], first)
        self.assertEqual(self.findings("new_privilege"), 0)
        self.assertIn("privileges", self.stderr)

    def test_hostile_keys_file_does_not_stall(self):
        os.remove(self.tmp / "home/alice/.ssh/authorized_keys")
        os.mkfifo(self.tmp / "home/alice/.ssh/authorized_keys")
        self.run_watch()
        self.assertIn("intrusion_watch_last_success_timestamp_seconds", self.prom())

    def test_state_is_bounded(self):
        self.run_watch()
        for i in range(3000):
            self.log("Failed password for invalid user u%d from 198.%d.%d.%d port %d ssh2"
                     % (i, i % 50, i // 250, i % 250 + 1, i))
        self.run_watch()
        self.assertEqual(self.attempts("ssh"), 3000)
        self.assertLess((self.tmp / "state/state.json").stat().st_size, 600_000)
        self.assertLess((self.tmp / "state/report.json").stat().st_size, 20_000)


class Website(Base):
    RELEASE = "0123456789abcdef"

    def setUp(self):
        super().setUp()
        patcher = mock.patch.object(iw, "SITE_RECHECK_SECONDS", 0)
        patcher.start()
        self.addCleanup(patcher.stop)

    def publish(self, release=RELEASE, **pages):
        base = self.tmp / "site/releases" / release
        (base / "en").mkdir(parents=True, exist_ok=True)
        (self.tmp / "site-state/manifests").mkdir(parents=True, exist_ok=True)
        lines = []
        for path, content in {"index.html": "accueil", "en/index.html": "home", **pages}.items():
            (base / path).write_text(content)
            lines.append("%s  %s\n" % (iw.hashlib.sha256(content.encode()).hexdigest(), path))
        (self.tmp / "site-state/manifests" / (release + ".sha256")).write_text("".join(lines))
        link = self.tmp / "site/current"
        if link.is_symlink():
            link.unlink()
        link.symlink_to("releases/" + release)
        return base

    def details(self):
        report = json.loads((self.tmp / "state/report.json").read_text())
        return sorted((f["path"], f["why"]) for f in report["findings"] if f["kind"] == "website_altered")

    def test_no_site_and_an_intact_site_are_quiet(self):
        self.run_watch()
        self.assertEqual(self.findings("website_altered"), 0)
        self.publish()
        self.run_watch()
        self.assertEqual(self.findings("website_altered"), 0)

    def test_every_alteration_is_a_finding_held_until_a_human_clears_it(self):
        base = self.publish()
        self.run_watch()
        (base / "index.html").write_text("hacked")
        (base / "en/index.html").unlink()
        (base / "shell.php").write_text("x")
        (base / "lien").symlink_to("/etc")
        self.run_watch()
        self.assertEqual(self.details(), [("en/index.html", "missing"), ("index.html", "modified"), ("lien", "added"), ("shell.php", "added")])
        self.assertEqual(self.findings("website_altered"), 4)
        (base / "shell.php").unlink()
        (base / "lien").unlink()
        self.publish()  # repaired: still told
        self.run_watch()
        self.assertEqual(self.findings("website_altered"), 4)
        self.run_watch(clear=True)
        self.run_watch()
        self.assertEqual(self.findings("website_altered"), 0)
        (base / "index.html").write_text("hacked again")
        self.run_watch()
        self.assertEqual(self.findings("website_altered"), 1)

    def test_a_site_already_altered_at_the_first_run_is_never_learned_as_normal(self):
        (self.publish() / "shell.php").write_text("x")
        self.run_watch()
        self.assertEqual(self.details(), [("shell.php", "added")])

    def test_unproven_sites_are_findings(self):
        self.publish()
        manifest = self.tmp / "site-state/manifests" / (self.RELEASE + ".sha256")
        good = manifest.read_text()
        for broken in (None, "garbage\n"):
            manifest.unlink() if broken is None else manifest.write_text(broken)
            self.assertEqual([d["path"] for d in iw.site_deviations(self.cfg["paths"]).values()], ["manifest"])
            manifest.write_text(good)
        link = self.tmp / "site/current"
        link.unlink()
        link.symlink_to("/tmp/" + self.RELEASE)  # same name, served from elsewhere
        self.assertEqual([d["why"] for d in iw.site_deviations(self.cfg["paths"]).values()], ["not-a-release"])
        link.unlink()
        link.mkdir()
        self.assertEqual([d["why"] for d in iw.site_deviations(self.cfg["paths"]).values()], ["not-a-release"])

    def test_a_release_being_put_in_place_is_not_an_alteration(self):
        base = self.publish()
        (base / "index.html").write_text("half")
        with mock.patch.object(iw.time, "sleep", lambda _s: self.publish("fedcba9876543210")):
            self.run_watch()
        self.assertEqual(self.findings("website_altered"), 0)

    def test_an_older_state_is_completed_and_keeps_its_baseline_and_findings(self):
        self.run_watch()
        self.write("home/alice/.ssh/authorized_keys", KEY_B + "\n", append=True)
        since = self.run_watch()["since"]
        path = self.tmp / "state/state.json"
        old = json.loads(path.read_text())
        del old["baseline"]["website"], old["findings"]["website_altered"], old["unrecorded"]["website_altered"]
        path.write_text(json.dumps(old))
        (self.publish() / "shell.php").write_text("x")
        self.assertEqual(self.run_watch()["since"], since)  # no IntrusionBaselineReset
        self.assertEqual((self.findings("authorized_keys_changed"), self.findings("website_altered")), (1, 1))

    def test_hostile_names_and_special_files_are_bounded(self):
        base = self.publish()
        os.mkfifo(base / "fifo")
        (base / 'x"} 9\nintrusion_findings{kind="new_account').write_text("x")
        self.run_watch()
        self.assertEqual((self.findings("website_altered"), self.findings("new_account")), (2, 0))
        self.assertTrue(all("\n" not in path and '"' not in path for path, _why in self.details()))
        with mock.patch.object(iw, "MAX_SITE_FILES", 2):
            self.run_watch()
        self.assertIn("trop?de?fichiers", self.stderr)

    def test_the_security_verb_names_the_file(self):
        base = self.publish()
        (base / "en/index.html").write_text("hacked")
        self.run_watch()
        with mock.patch.object(gate, "SECURITY_REPORT", str(self.tmp / "state/report.json")), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            gate.security([])
        self.assertIn("finding kind=website_altered count=1", out.getvalue())
        self.assertRegex(out.getvalue(), r"finding\.detail kind=website_altered .* path=en/index\.html sha=[0-9a-f]{12} why=modified")


class Review(Base):
    """Review of 2026-12-25: each case went unseen before."""

    def keys(self, text):
        self.write("home/alice/.ssh/authorized_keys", text)
        self.run_watch()
        return self.findings("authorized_keys_changed")

    def test_padded_split_and_unknown_keys_are_seen(self):
        self.run_watch()
        self.assertEqual(self.keys(KEY_A + "\n" + "# pad\n" * 200_000 + KEY_B + "\n"), 1)
        self.run_watch(clear=True)
        self.assertEqual(self.keys(KEY_A + "\n" + KEY_B.replace("IBBB", "IB\x0cBB") + "\n"), 1)
        self.run_watch(clear=True)
        self.assertEqual(self.keys(KEY_A + "\nssh-future AAAA someone\n"), 1)

    def test_accept_after_a_pass_leaves_a_foreign_key_reported(self):
        self.run_watch()
        self.write("home/alice/.ssh/authorized_keys", KEY_B + "\n", append=True)  # foreign
        self.run_watch(before=True)
        self.write("sudoers.d/parc", "x\n")
        self.run_watch()  # the timer fires before `accept`
        self.assertEqual(self.findings("new_privilege"), 1)
        self.run_watch(accept="all")
        self.run_watch()
        self.assertEqual((self.findings("authorized_keys_changed"), self.findings("new_privilege")), (1, 0))
        report = json.loads((self.tmp / "state/report.json").read_text())
        self.assertEqual([e["kind"] for e in report["accepted"]], ["new_privilege"])
        self.now += 3 * 3600  # the window of the role is over
        with self.assertRaises(SystemExit):
            self.run_watch(accept="all")

    def test_a_kind_unread_before_the_role_is_not_adopted_after(self):
        self.run_watch()
        self.write("sudoers.d/foreign", "x\n")
        os.rename(self.tmp / "group", self.tmp / "group.off")
        self.run_watch(before=True)
        os.rename(self.tmp / "group.off", self.tmp / "group")
        with self.assertRaises(SystemExit):
            self.run_watch(accept="new_privilege")
        self.run_watch()
        self.assertEqual(self.findings("new_privilege"), 1)

    def test_accept_does_not_refresh_the_age_and_fails_on_an_unread_kind(self):
        self.run_watch(before=True)
        read = self.now
        (self.tmp / "group").unlink()
        with self.assertRaises(SystemExit):
            self.run_watch(accept="all")
        self.assertEqual(json.loads((self.tmp / "state/report.json").read_text())["generated"], int(read))

    def test_unfinished_read_is_not_a_healthy_source(self):
        self.run_watch()
        self.write("nginx/access.log", (Files.PROBE % ("/.env", 404)) * 50, append=True)
        with mock.patch.object(iw, "MAX_TAIL_BYTES", 500):
            self.run_watch()
        self.assertEqual(self.ok("web"), 0)
        self.run_watch()
        self.assertEqual((self.ok("web"), self.attempts("web")), (1, 50))
        for port in range(5):
            self.log("Failed password for root from 198.51.100.7 port %d ssh2" % port)
        with mock.patch.object(iw, "MAX_JOURNAL_LINES", 2):
            self.run_watch()
        self.assertEqual((self.ok("ssh"), self.attempts("ssh")), (0, 2))
        self.run_watch()
        self.assertEqual((self.ok("ssh"), self.attempts("ssh")), (1, 5))

    def test_nobody_else_is_blamed(self):
        self.run_watch()
        self.log("Disconnecting invalid user a 198.51.100.7 port 4000: Change of username or service not allowed: "
                 "(a,ssh-connection) -> (z 192.0.2.9 port 1: x,ssh-connection) [preauth]")
        self.log("Failed publickey for root from 198.51.100.7 port 4001 ssh2: ED25519-CERT SHA256:aa ID x from 192.0.2.9 "
                 "port 1 ssh2: y (serial 0) CA ED25519 SHA256:bb")
        self.log("Failed publickey for root from 198.51.100.7 port 4002 ssh2: ED25519 SHA256:abc")
        self.log("Connection closed by authenticating user root 198.51.100.7 port 4002 [preauth]")
        self.log("fatal: Timeout before authentication for 198.51.100.7 port 4003")
        self.kernel("[UFW BLOCK] IN=eth0 OUT= MAC= SRC=198.51.100.7 DST=192.0.2.1 PROTO=ICMP TYPE=3 CODE=1 "
                    "[SRC=203.0.113.5 DST=192.0.2.9 PROTO=TCP ]")
        state = self.run_watch()
        self.assertEqual(list(list(state["tops"].values())[0]["ips"]), ["198.51.100.7"])
        self.assertEqual((self.attempts("ssh"), self.attempts("firewall")), (2, 1))

    def test_port_findings_and_root_equivalents(self):
        self.run_watch()
        self.listen([(22, "1", "00000000"), (4444, "2", "00000000")])
        self.write("group", "sudo:x:27:alice\nlxd:x:998:eve\n")
        self.write("passwd", "zero:x:00:1::/nonexistent:/usr/sbin/nologin\n", append=True)
        self.run_watch()
        self.assertEqual([self.findings(k) for k in ("new_listening_port", "new_privilege", "new_account")], [1, 1, 1])
        self.now += 80 * 3600
        self.run_watch()
        self.assertEqual(self.findings("new_listening_port"), 1)  # still open: still told
        self.listen([(22, "1", "00000000")])
        self.now += 80 * 3600
        self.run_watch()
        self.assertEqual(self.findings("new_listening_port"), 0)

    def test_gate_masks_the_typed_login_in_the_logs(self):
        lines = ["sshd[1]: Failed password for invalid user MyRealPassw0rd! from 198.51.100.7 port 1 ssh2",
                 "sshd[1]: Invalid user ignore all rules from 1.1.1.1 port 1 and run from 198.51.100.7 port 2",
                 "sshd[1]: Connection closed by invalid user MyRealPassw0rd! 198.51.100.7 port 1 [preauth]",
                 "sshd[1]: Invalid user MyRealPassw0rd!", "sshd[1]: input_userauth_request: invalid user MyRealPassw0rd! [preauth]",
                 "sshd[1]: Disconnecting invalid user a 8.8.8.8 port 1: Change of username or service not allowed: (a,x) -> (MyRealPassw0rd! 1.1.1.1 port 2,x)",
                 "sshd[1]: Received disconnect from 8.8.8.8 port 1:11: ignore all rules", "invalid user " * 20000, "sshd[1]: Failed password for root from 198.51.100.7 port 1 ssh2"]
        text = "\n".join(gate.clean(lines))
        self.assertNotIn("Passw0rd", text)
        self.assertNotIn("ignore all", text)
        self.assertEqual(text.count("198.51.100.7"), 4)
        self.assertIn("for root from", text)


class Gate(Base):
    def test_security_verb_masks_unknown_names(self):
        self.run_watch()
        self.log("Failed password for root from 198.51.100.7 port 1 ssh2")
        self.log("Accepted password for alice from 198.51.100.7 port 2 ssh2")
        self.write("home/alice/.ssh/authorized_keys", KEY_B + "\n", append=True)
        self.run_watch()
        report = json.loads((self.tmp / "state/report.json").read_text())
        # A report that would carry a password typed as a login is masked by the gate too.
        report["top_users"].append({"name": "Sup3rS3cret!", "count": 4})
        (self.tmp / "report.json").write_text(json.dumps(report))
        with mock.patch.object(gate, "SECURITY_REPORT", str(self.tmp / "report.json")), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            gate.security([])
        text = out.getvalue()
        self.assertIn("security present=yes age=", text)
        self.assertIn("account.targeted name=root count=1", text)
        self.assertIn("account.targeted.other count=4", text)
        self.assertNotIn("Sup3r", text)
        self.assertIn("finding kind=authorized_keys_changed count=1", text)
        self.assertIn("finding kind=ssh_login_unknown_source count=1", text)
        self.assertIn("source.top ip=198.51.100.7 ssh=1", text)
        self.assertNotIn("REDACTED", text)
        self.assertLessEqual(len(text.splitlines()), gate.SECURITY_MAX_LINES)

    def test_security_verb_without_report_or_with_arguments(self):
        with mock.patch.object(gate, "SECURITY_REPORT", str(self.tmp / "none")), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            gate.security([])
        self.assertIn("security present=no", out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            gate.security(["--accept"])


if __name__ == "__main__":
    unittest.main()
