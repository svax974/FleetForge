#!/usr/bin/env python3
#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""Tests of the `wglink` family pieces that run WITHOUT any host (stdlib unittest):
    • the svcprobe collector wglink-metrics.sh: `bash -n`, then `check` and `metrics` against a fake `wg`
      (recent handshake, stale handshake, never handshaked, interface absent).
    python3 -I Ansible/scripts/test_wglink_family.py -v
The link derivation, the rendered wg-quick file and the stale ufw rules are checked by running the role's tasks
locally (Ansible/docs/wglink.md). No address, key or secret of a real parc."""
import os
import subprocess
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "playbooks", "roles", "wglink-monitoring", "files", "wglink-metrics.sh")

FAKE_WG = """#!/bin/bash
# fake `wg show <iface> latest-handshakes|transfer`
[ "$2" = "wg-ok" ] || [ "$2" = "wg-old" ] || [ "$2" = "wg-never" ] || exit 1
case "$3" in
  latest-handshakes)
    case "$2" in
      wg-ok) echo "FAKEPEERKEY= $(( $(date +%s) - 30 ))" ;;
      wg-old) echo "FAKEPEERKEY= $(( $(date +%s) - 900 ))" ;;
      wg-never) echo "FAKEPEERKEY= 0" ;;
    esac ;;
  transfer) echo "FAKEPEERKEY= 1234 5678" ;;
esac
"""


class CollectorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        path = os.path.join(cls.tmp, "wg")
        with open(path, "w") as fh:
            fh.write(FAKE_WG)
        os.chmod(path, 0o755)
        cls.env = dict(os.environ, PATH=cls.tmp + os.pathsep + os.environ["PATH"])

    def run_script(self, *args):
        return subprocess.run(["bash", SCRIPT, *args], capture_output=True, text=True, env=self.env, timeout=10)

    def test_syntax(self):
        self.assertEqual(subprocess.run(["bash", "-n", SCRIPT]).returncode, 0)

    def test_check_follows_the_handshake_age(self):
        self.assertEqual(self.run_script("check", "l", "wg-ok", "300").returncode, 0)
        self.assertNotEqual(self.run_script("check", "l", "wg-old", "300").returncode, 0)
        self.assertNotEqual(self.run_script("check", "l", "wg-never", "300").returncode, 0)
        self.assertNotEqual(self.run_script("check", "l", "wg-absent", "300").returncode, 0)

    def test_metrics_lines_without_help_or_key(self):
        out = self.run_script("metrics", "btcpay-node", "wg-ok", "300").stdout
        lines = out.strip().split("\n")
        self.assertEqual(len(lines), 3)
        age = int(lines[0].rsplit(" ", 1)[1])
        self.assertTrue(lines[0].startswith('wglink_handshake_age_seconds{wglink="btcpay-node"} '))
        self.assertTrue(0 <= age < 120, age)
        self.assertIn('wglink_rx_bytes{wglink="btcpay-node"} 1234', lines)
        self.assertIn('wglink_tx_bytes{wglink="btcpay-node"} 5678', lines)
        self.assertNotIn("FAKEPEERKEY", out)
        self.assertNotIn("# HELP", out)

    def test_metrics_when_never_handshaked_or_absent(self):
        self.assertIn('wglink_handshake_age_seconds{wglink="l"} -1', self.run_script("metrics", "l", "wg-never", "300").stdout)
        absent = self.run_script("metrics", "l", "wg-absent", "300").stdout
        self.assertIn('wglink_handshake_age_seconds{wglink="l"} -1', absent)
        self.assertIn('wglink_rx_bytes{wglink="l"} 0', absent)


if __name__ == "__main__":
    unittest.main()
