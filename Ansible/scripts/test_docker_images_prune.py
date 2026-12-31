#!/usr/bin/env python3
#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""Purge des images locales (rôle docker-repo-install), jouée contre un faux Docker.
    python3 -I Ansible/scripts/test_docker_images_prune.py -v
"""
import contextlib
import importlib.util
import io
import os
import subprocess
import unittest
from datetime import datetime, timezone

PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    "playbooks", "roles", "docker-repo-install", "files", "docker-images-prune.py")
spec = importlib.util.spec_from_file_location("prune", PATH)
prune = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prune)

OLD, NEW = "2026-01-01T10:00:00.123456789Z", "2999-01-01T10:00:00+01:00"
IMAGES = [("sha256:run", "app/back", "v3", OLD), ("sha256:prev", "app_back", "previous", OLD),
          ("sha256:prev", "app/back", "v2", OLD), ("sha256:old", "app/back", "v1", OLD),
          ("sha256:old", "mirror/app/back", "v1", OLD), ("sha256:none", "<none>", "<none>", OLD),
          ("sha256:new", "app/back", "v4", NEW), ("sha256:undated", "app/back", "v0", "")]


class FakeDocker:
    def __init__(self, broken=False, refused=()):
        self.broken, self.refused, self.removed = broken, set(refused), []

    def __call__(self, *args):
        code, out = 0, ""
        if self.broken:
            code = 1
        elif args[0] == "ps":
            out = "c1\n"
        elif args[0] == "inspect":
            out = "sha256:run\n"
        elif args[0] == "images":
            out = "".join(f"{i} {r} {t}\n" for i, r, t, _ in IMAGES)
        elif args[:2] == ("image", "inspect"):
            out = "".join(sorted({f"{i} {d}\n" for i, _, _, d in IMAGES if i in args}))
        elif args[0] == "rmi":
            code = 1 if args[1] in self.refused else 0
            if not code:
                self.removed.append(args[1])
        return subprocess.CompletedProcess(args, code, out, "")


class PruneTests(unittest.TestCase):
    def run_main(self, fake, *argv):
        prune.docker = fake
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = prune.main(list(argv))
        return code, out.getvalue()

    def test_only_old_images_without_container_nor_previous_tag_are_removed(self):
        fake = FakeDocker()
        code, out = self.run_main(fake, "7")
        self.assertEqual(code, 0, out)
        self.assertEqual(sorted(fake.removed), ["app/back:v1", "mirror/app/back:v1", "sha256:none"])

    def test_the_age_is_counted_from_the_creation_date(self):
        prune.docker = FakeDocker()
        self.assertEqual(prune.plan(7, now=datetime(2026, 1, 5, tzinfo=timezone.utc)), {})

    def test_a_dry_run_removes_nothing(self):
        fake = FakeDocker()
        code, out = self.run_main(fake, "7", "--dry-run")
        self.assertEqual((code, fake.removed), (0, []))
        self.assertIn("app/back:v1", out)

    def test_a_refusal_of_docker_is_counted_not_forced(self):
        code, out = self.run_main(FakeDocker(refused={"sha256:none"}), "7")
        self.assertEqual(code, 0)
        self.assertIn("refusées : 1", out)

    def test_a_silent_docker_fails_and_bad_arguments_are_refused(self):
        self.assertEqual(self.run_main(FakeDocker(broken=True), "7")[0], 1)
        for argv in ((), ("0",), ("x",), ("7", "--force")):
            fake = FakeDocker()
            self.assertEqual(self.run_main(fake, *argv)[0], 2, argv)
            self.assertEqual(fake.removed, [])


if __name__ == "__main__":
    unittest.main()
