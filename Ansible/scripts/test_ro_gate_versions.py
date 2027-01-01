#!/usr/bin/env python3
#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""Tests du verbe `versions` de ro-gate (stdlib unittest), sans machine ni root :
python3 -I Ansible/scripts/test_ro_gate_versions.py -v

La passerelle tourne en root : ce qui décide du compte sous lequel un programme est lancé est contrôlé ici, cas par cas."""
import importlib.util
import io
import os
import stat
import sys
import tempfile
import unittest
import unittest.mock

sys.dont_write_bytecode = True
ROLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "playbooks/roles/readonly-user-install")
SPEC = importlib.util.spec_from_file_location("ro_gate", os.path.join(ROLE, "files/ro-gate.py"))
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)

NOBODY = 65534
DIRECTORY, PROGRAM = stat.S_IFDIR | 0o755, stat.S_IFREG | 0o755
DIGEST = "sha256:" + "ab" * 32

SIMULATION = """\
Reading package lists...
The following upgrades have been deferred due to phasing:
  systemd udev
The following packages have been kept back:
  docker-ce
The following NEW packages will be installed:
  linux-image-6.8.0-99-generic
The following packages will be upgraded:
  libssl3t64 tzdata
Inst libssl3t64 [3.0.13-0ubuntu3.5] (3.0.13-0ubuntu3.6 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst linux-image-6.8.0-99-generic (6.8.0-99.99 Ubuntu:24.04/noble-updates [amd64])
Inst tzdata [2024a-0ubuntu1] (2026b-0ubuntu1 Ubuntu:24.04/noble-updates [all])
Conf libssl3t64 (3.0.13-0ubuntu3.6 Ubuntu:24.04/noble-updates [amd64])
"""


class PackageTests(unittest.TestCase):
    def test_a_simulation_is_read(self):
        upgrades, kept = gate.parse_simulation(SIMULATION)
        self.assertEqual([(u["name"], u["installed"], u["security"]) for u in upgrades],
                         [("libssl3t64", "3.0.13-0ubuntu3.5", True), ("linux-image-6.8.0-99-generic", None, False), ("tzdata", "2024a-0ubuntu1", False)])
        self.assertEqual(set(kept), {"systemd", "udev", "docker-ce"})
        self.assertIn("progressif", kept["udev"])
        self.assertIn("retenu", kept["docker-ce"])

    def test_the_lines_of_the_contract(self):
        upgrades, kept = gate.parse_simulation(SIMULATION)
        lines = gate.package_lines(upgrades, kept, {"libssl3t64": "openssl"}, 1767300000)
        self.assertEqual(lines[0], "apt pending=2 security=1 updated=1767300000 new=1 kept=3")
        self.assertEqual(lines[1], "pkg name=libssl3t64 source=openssl installed=3.0.13-0ubuntu3.5 candidate=3.0.13-0ubuntu3.6 security=yes")
        self.assertTrue(lines[2].startswith("pkg name=tzdata source=tzdata "))
        self.assertRegex(lines[3], r'^pkg name=docker-ce error="retenu .+"$')

    def test_what_is_not_shown_is_said_and_security_comes_first(self):
        many = [{"name": f"p{i:03}", "installed": "1", "candidate": "2", "security": i == 199} for i in range(200)]
        lines = gate.package_lines(many, {}, {}, None)
        self.assertIn("name=p199 ", lines[1])
        self.assertEqual(lines[-1], f'pkg error="{200 - gate.VERSIONS_MAX_PACKAGES} autre(s) paquet(s) non affiché(s)"')

    def test_a_hostile_value_does_not_forge_a_field(self):
        line = gate.package_lines([{"name": "x security=yes", "installed": "1\npkg name=y", "candidate": "2", "security": False}], {}, {}, None)[1]
        self.assertEqual(line, "pkg name=? source=? installed=? candidate=2 security=no")
        self.assertEqual(gate.unread("binary name=x", 'a" version=9\nos id=z').count('"'), 2)

    def test_two_entries_of_one_machine_say_the_same_and_a_clone_does_not(self):
        def said(ident, boot):
            files = {"/etc/machine-id": ident, "/proc/sys/kernel/random/boot_id": boot}
            with unittest.mock.patch("builtins.open", lambda path, **_: io.StringIO(files[path])):
                return gate.same_machine()

        one = said("abc\n", "boot-1\n")
        self.assertRegex(one, r"^[0-9a-f]{16}$")
        self.assertEqual(one, said("abc", "boot-1"))
        self.assertNotEqual(one, said("abc", "boot-2"))
        with unittest.mock.patch("builtins.open", side_effect=PermissionError):
            self.assertIsNone(gate.same_machine())

    def test_a_kernel_waits_for_a_reboot_only_in_its_own_flavour(self):
        boot = ["vmlinuz-6.8.0-9-generic", "vmlinuz-6.8.0-101-generic", "vmlinuz-6.9.0-1-lowlatency", "initrd.img-7.0.0-1-generic"]
        self.assertEqual(gate.newer_kernel(boot, "6.8.0-9-generic"), "6.8.0-101-generic")
        self.assertIsNone(gate.newer_kernel(boot, "6.8.0-101-generic"))
        self.assertIsNone(gate.newer_kernel(boot, "6.1.0-28-amd64"))


class ImageTests(unittest.TestCase):
    def test_names_take_the_form_of_the_sheets(self):
        self.assertEqual(gate.image_name("docker.io/library/registry:2.8.3"), ("registry:2.8.3", "registry"))
        self.assertEqual(gate.image_name("prom/prometheus:v3.17.0@" + DIGEST), ("prom/prometheus:v3.17.0", "prom/prometheus"))
        self.assertEqual(gate.image_name("localhost:5000/app"), ("localhost:5000/app", "localhost:5000/app"))

    def test_the_version_of_a_base_image_is_not_the_one_of_the_software(self):
        inherited = {"Labels": {"org.opencontainers.image.ref.name": "ubuntu", "org.opencontainers.image.version": "24.04"}}
        self.assertIsNone(gate.image_version("storjlabs/storagenode", inherited))
        self.assertEqual(gate.image_version("ubuntu", inherited), "24.04")
        self.assertEqual(gate.image_version("haproxy", {"Env": ["PATH=/bin", "HAPROXY_VERSION=3.0.35"]}), "3.0.35")
        self.assertIsNone(gate.image_version("x/y", {"Labels": {"org.opencontainers.image.version": "latest"}}))

    def test_the_line_keeps_the_digest_of_its_own_repository(self):
        image = {"RepoDigests": ["mirror/prometheus@sha256:" + "cd" * 32, "prom/prometheus@" + DIGEST], "Created": "2026-12-11T09:08:54.1Z",
                 "Config": {"Labels": {"org.opencontainers.image.version": "v3.17.0"}}}
        self.assertEqual(gate.image_line("prometheus", "prom/prometheus:v3.17.0", image),
                         f"image container=prometheus image=prom/prometheus:v3.17.0 digest={DIGEST} version=v3.17.0 created=1796980134")
        self.assertNotIn("digest=", gate.image_line("x", "local/app:1", {"RepoDigests": [], "Created": None}))


class AccountTests(unittest.TestCase):
    def test_a_program_never_runs_as_root(self):
        root = [(0, DIRECTORY), (0, DIRECTORY), (0, PROGRAM)]
        self.assertEqual(gate.runs_as(root, NOBODY), (NOBODY, None))

    def test_it_runs_as_who_can_change_it(self):
        self.assertEqual(gate.runs_as([(0, DIRECTORY), (1001, DIRECTORY), (1001, PROGRAM)], NOBODY), (1001, None))
        self.assertEqual(gate.runs_as([(0, DIRECTORY), (1001, DIRECTORY), (0, PROGRAM)], NOBODY), (1001, None))

    def test_it_does_not_run_when_nobody_can_tell_who(self):
        for steps in ([(0, DIRECTORY), (1001, DIRECTORY), (1002, PROGRAM)], [(0, DIRECTORY), (0, stat.S_IFREG | 0o777)],
                      [(0, stat.S_IFDIR | 0o1777), (0, PROGRAM)]):
            account, why = gate.runs_as(steps, NOBODY)
            self.assertIsNone(account)
            self.assertTrue(why)

    def test_root_is_refused_at_the_last_step_too(self):
        for uid, gid in ((0, 0), (0, 1001), (1001, 0)):
            self.assertEqual(gate.run_dropped(["/bin/echo", "1.2.3"], uid, gid, 5), ("", "refusé : tournerait en root"))

    def test_every_link_on_the_way_counts(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = os.path.realpath(folder)
            program = os.path.join(folder, "v1", "tool")
            os.mkdir(os.path.dirname(program))
            with open(program, "w", encoding="ascii"):
                pass
            os.chmod(program, 0o755)
            os.symlink("v1", os.path.join(folder, "current"))
            direct, linked = gate.path_steps(program), gate.path_steps(os.path.join(folder, "current", "tool"))
            self.assertEqual(len(linked), len(direct) + 1)
            self.assertEqual(linked[-1], direct[-1])
            os.mkfifo(os.path.join(folder, "pipe"))
            with self.assertRaises(OSError):
                gate.path_steps(os.path.join(folder, "pipe"))
            with self.assertRaises(OSError):
                gate.read_small(os.path.join(folder, "pipe"))
            os.symlink("loop", os.path.join(folder, "loop"))
            with self.assertRaises(OSError):
                gate.path_steps(os.path.join(folder, "loop"))

    def test_the_binaries_are_fixed_commands(self):
        for name, path, argument, pattern in gate.BINARIES:
            self.assertTrue(path.startswith("/"), name)
            self.assertIn(argument, ("--version", "-v", "version"), name)
            self.assertIsNone(gate.version_in("no number here", pattern), name)


class VersionTests(unittest.TestCase):
    def test_the_number_is_found_in_real_answers(self):
        for text, expected in (("node_exporter, version 1.8.2 (branch: HEAD, revision: f1e0e83)", "1.8.2"), ("nginx version: nginx/1.24.0 (Ubuntu)", "1.24.0"),
                               ("Bitcoin Core daemon version v31.3.0", "31.3.0"), ("\x1b[1mbrk\x1b[0m 0.11.2", "0.11.2"), ("x v2.0.0-rc.1", "2.0.0-rc.1"),
                               ("go version go1.27.2 linux/amd64", "1.27.2"), ("OpenClaw 2026.12.21 (abc)", "2026.12.21")):
            self.assertEqual(gate.version_in(text, gate.DOTTED), expected)
        self.assertEqual(gate.version_in("version: 11669 (abcdef)", next(b[3] for b in gate.BINARIES if b[0] == "llama-server")), "11669")

    def test_the_node_of_a_service_is_the_one_its_unit_names(self):
        unit = "[Service]\nEnvironment=X=/opt/node-v20.1.0/bin/node\nExecStart=/home/a/.openclaw/tools/node-v24.24.0/bin/node gateway\n"
        self.assertEqual(gate.UNIT_NODE.search(unit)[1], "24.24.0")
        self.assertIsNone(gate.UNIT_NODE.search("ExecStart=/usr/bin/node x\n"))


if __name__ == "__main__":
    unittest.main()
