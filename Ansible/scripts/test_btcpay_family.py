#!/usr/bin/env python3
#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""Tests of the `btcpay` family pieces that run WITHOUT any host (stdlib unittest + Jinja2 — Ansible's):
    • the `rpcauth` filter (playbooks/filter_plugins/rpcauth.py), checked the way bitcoind checks an rpcauth line ;
    • the rendered backup script (both instance kinds) and the metrics collector: `bash -n` ;
    • the per-instance Compose override, rendered and parsed back (one `container_name: !reset null` per service).
    /opt/homebrew/Cellar/ansible/<version>/libexec/bin/python -I Ansible/scripts/test_btcpay_family.py -v
No address, key or secret of a real parc."""
import hashlib
import hmac
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PLAYBOOKS = os.path.join(os.path.dirname(HERE), "playbooks")
ROLES = os.path.join(PLAYBOOKS, "roles")

try:
    import jinja2
except ImportError:  # pragma: no cover - environment guard
    jinja2 = None


def load_rpcauth():
    spec = importlib.util.spec_from_file_location(
        "rpcauth", os.path.join(PLAYBOOKS, "filter_plugins", "rpcauth.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def bitcoind_accepts(line, user, password):
    """Mirror of bitcoind's check (httprpc.cpp): `<user>:<salt>$<hash>`, hash = HMAC-SHA256(key=salt, msg=password)."""
    name, _, rest = line.partition(":")
    salt, _, digest = rest.partition("$")
    expected = hmac.new(salt.encode(), password.encode(), hashlib.sha256).hexdigest()
    return name == user and hmac.compare_digest(expected, digest)


class RpcauthFilterTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.mod = load_rpcauth()
        except ImportError as exc:  # ansible.errors absent outside Ansible's interpreter
            raise unittest.SkipTest(f"Ansible's Python required: {exc}")
        cls.rpcauth = staticmethod(cls.mod.FilterModule().filters()["rpcauth"])

    def test_line_is_accepted_like_bitcoind_does(self):
        password = "FAKE-" + "x" * 35
        line = self.rpcauth(password, "nbxplorer_prod")
        self.assertTrue(bitcoind_accepts(line, "nbxplorer_prod", password))
        self.assertFalse(bitcoind_accepts(line, "nbxplorer_prod", password + "y"))

    def test_line_is_stable_across_runs_and_changes_with_the_password(self):
        a = self.rpcauth("FAKE-one-password-0123456789", "nbxplorer_prod")
        self.assertEqual(a, self.rpcauth("FAKE-one-password-0123456789", "nbxplorer_prod"))
        self.assertNotEqual(a, self.rpcauth("FAKE-two-password-0123456789", "nbxplorer_prod"))
        self.assertNotEqual(a.split(":")[1], self.rpcauth("FAKE-one-password-0123456789", "nbxplorer_test").split(":")[1])

    def test_salt_and_hash_have_bitcoin_core_shape(self):
        _, rest = self.rpcauth("FAKE-password-0123456789abcd", "u").split(":")
        salt, digest = rest.split("$")
        self.assertRegex(salt, r"\A[0-9a-f]{32}\Z")
        self.assertRegex(digest, r"\A[0-9a-f]{64}\Z")

    def test_refuses_bad_input(self):
        err = self.mod.AnsibleFilterError
        for user in ["", "a:b", "a b", "a\nb", "x" * 65, None]:
            with self.assertRaises(err, msg=repr(user)):
                self.rpcauth("FAKE-password-0123456789", user)
        for password in ["", "a\nb", "a\rb", None]:
            with self.assertRaises(err, msg=repr(password)):
                self.rpcauth(password, "nbxplorer_prod")


@unittest.skipIf(jinja2 is None, "Jinja2 required (Ansible's Python)")
class RenderedScriptsTest(unittest.TestCase):
    def render(self, role, name, **ctx):
        env = jinja2.Environment(loader=jinja2.FileSystemLoader(os.path.join(ROLES, role, "templates")),
                                 undefined=jinja2.StrictUndefined, keep_trailing_newline=True)
        return env.get_template(name).render(**ctx)

    def bash_n(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as fh:
            fh.write(text)
        try:
            res = subprocess.run(["bash", "-n", fh.name], capture_output=True, text=True)
        finally:
            os.unlink(fh.name)
        self.assertEqual(res.returncode, 0, res.stderr)

    def backup_ctx(self, lightning):
        return dict(
            btcpay_instance="test", btcpay_lightning=lightning, btcpay_project="btcpay-test",
            btcpay_cli="/usr/local/sbin/btcpay-test", btcpay_backup_name="btcpay-test",
            btcpay_backup_dest_host="backup-btcpay", btcpay_backup_dest_user="dbbackup",
            btcpay_backup_dest_addr="192.0.2.10", btcpay_backup_dest_port=22,
            btcpay_backup_dest_dir="/home/dbbackup/backups/btcpay-test",
            btcpay_backup_ssh_key="/root/.ssh/id_ed25519_btcpay-test", btcpay_backup_known_hosts="/root/.ssh/known_hosts",
            btcpay_backup_min_free_gb=20, btcpay_backup_encrypt_recipient="age1" + "q" * 58,
            node_exporter_textfile_dir="/var/lib/node_exporter/textfile_collector")

    def test_backup_script_parses_for_both_instance_kinds(self):
        for lightning in ("none", "phoenixd"):
            with self.subTest(lightning=lightning):
                text = self.render("btcpay-backup-install", "btcpay-backup.sh.j2", **self.backup_ctx(lightning))
                self.bash_n(text)
                self.assertIn(f'LIGHTNING="{lightning}"', text)
                self.assertIn('RECIPIENT="age1', text)

    def test_metrics_collector_parses(self):
        with open(os.path.join(ROLES, "btcpay-monitoring", "files", "btcpay-metrics.sh")) as fh:
            self.bash_n(fh.read())

    def test_override_resets_every_container_name(self):
        text = self.render("btcpay-install", "compose.override.yml.j2",
                           btcpay_project="btcpay-test", btcpay_override_services=["btcpayserver", "nbxplorer", "postgres"])
        self.assertEqual(text.count("container_name: !reset null"), 3)
        for svc in ("btcpayserver", "nbxplorer", "postgres"):
            self.assertIn(f"  {svc}:", text)


if __name__ == "__main__":
    sys.exit(unittest.main())
