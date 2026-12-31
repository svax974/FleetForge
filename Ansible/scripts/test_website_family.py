#!/usr/bin/env python3
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
"""Tests of the `website` family pieces that run WITHOUT any host: packing of the pages (identifier, refusals), the release
collector, and the intrusion watch reading what the packing wrote (the two halves of the integrity check).

    python3 -I Ansible/scripts/test_website_family.py -v
"""

import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock

ROLES = pathlib.Path(__file__).resolve().parent.parent / "playbooks" / "roles"
PACK = ROLES / "website-install" / "files" / "pack.py"
WATCH = ROLES / "intrusion-watch-install" / "files" / "intrusion-watch.py"
COLLECTOR = ROLES / "website-monitoring" / "files" / "website-metrics.sh"


class WebsiteFamily(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="website-test-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.dist = self.tmp / "dist"
        (self.dist / "en").mkdir(parents=True)
        (self.dist / "index.html").write_text("<h1>Accueil</h1>")
        (self.dist / "en" / "index.html").write_text("<h1>Home</h1>")

    def pack(self, out: str = "out") -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-I", PACK, self.dist, self.tmp / out], capture_output=True, text=True)

    def publish(self) -> pathlib.Path:
        """Déplie la version comme le fait le rôle ; rend le dossier servi."""
        release = self.pack().stdout.strip()
        served = self.tmp / "www" / "releases" / release
        served.mkdir(parents=True)
        with tarfile.open(self.tmp / "out" / "site.tar.gz") as tar:
            tar.extractall(served, filter="data")
        (self.tmp / "state" / "manifests").mkdir(parents=True)
        shutil.copy(self.tmp / "out" / "manifest.sha256", self.tmp / "state" / "manifests" / f"{release}.sha256")
        os.symlink(f"releases/{release}", self.tmp / "www" / "current")
        return served

    def deviations(self) -> list[tuple[str, str]]:
        """Ce que la veille d'intrusion dit du site publié."""
        spec = importlib.util.spec_from_file_location("intrusion_watch", WATCH)
        watch = importlib.util.module_from_spec(spec)
        with mock.patch("sys.dont_write_bytecode", True):
            spec.loader.exec_module(watch)
        found = watch.site_deviations({"website_root": str(self.tmp / "www"), "website_state_dir": str(self.tmp / "state")})
        return sorted((item["path"], item["why"]) for item in found.values())

    def metrics(self) -> str:
        return subprocess.run(["bash", COLLECTOR, self.tmp / "www"], capture_output=True, text=True, check=True).stdout

    def test_same_content_same_identifier(self) -> None:
        first = self.pack("a")
        os.utime(self.dist / "index.html", (1, 1))
        self.assertRegex(first.stdout.strip(), r"\A[0-9a-f]{16}\Z")
        self.assertEqual(first.stdout, self.pack("b").stdout)
        (self.dist / "index.html").write_text("<h1>Autre</h1>")
        self.assertNotEqual(first.stdout, self.pack("c").stdout)

    def test_files_carry_a_real_date(self) -> None:
        # Une date figée donne un ETag nginx identique à taille égale : une page modifiée resterait en cache.
        self.pack()
        with tarfile.open(self.tmp / "out" / "site.tar.gz") as tar:
            self.assertTrue(all(item.mtime > 1_600_000_000 and item.uid == 0 for item in tar))

    def test_refusals(self) -> None:
        link = self.dist / "lien"
        link.symlink_to("/etc/passwd")
        self.assertEqual(self.pack().returncode, 1)
        link.unlink()
        odd = self.dist / "a b\n.html"
        odd.write_text("x")
        self.assertEqual(self.pack().returncode, 1)
        odd.unlink()
        self.assertEqual(self.pack().returncode, 0)
        (self.dist / "index.html").unlink()
        self.assertEqual(self.pack().returncode, 1)

    def test_the_intrusion_watch_reads_what_the_packing_wrote(self) -> None:
        served = self.publish()
        self.assertEqual(self.deviations(), [])
        (served / "shell.php").write_text("x")
        (served / "index.html").write_text("altéré")
        (served / "en" / "index.html").unlink()
        self.assertEqual(self.deviations(), [("en/index.html", "missing"), ("index.html", "modified"), ("shell.php", "added")])

    def test_collector_names_the_release(self) -> None:
        self.assertIn('website_release_info{release="inconnue"} 1', self.metrics())
        self.assertIn(f'website_release_info{{release="{self.publish().name}"}} 1', self.metrics())

    def test_collector_probes_every_path_at_once(self) -> None:
        fake = self.tmp / "bin"
        fake.mkdir()
        # Faux curl : note ses arguments ; un proxy éteint fait attendre, une page fermée échoue.
        (fake / "curl").write_text(
            '#!/bin/bash\necho "$*" >> "$CURL_LOG"\ncase "$*" in *192.0.2.*) sleep 1; exit 28 ;; */ferme/*) exit 22 ;; esac\n')
        (fake / "curl").chmod(0o755)
        log = self.tmp / "curl.log"
        probes = ["/en/", "127.0.0.1", "www.example.org", "/en/",
                  "/ferme/", "127.0.0.1", "www.example.org", "/ferme/",
                  "adresse publique de proxyA", "192.0.2.1", "www.example.org", "/",
                  "adresse publique de proxyB", "192.0.2.2", "www.example.org", "/",
                  'nom "public" (DNS)', "-", "www.example.org", "/"]
        env = {**os.environ, "PATH": f"{fake}:{os.environ['PATH']}", "CURL_LOG": str(log)}
        started = time.monotonic()
        out = subprocess.run(["bash", COLLECTOR, self.tmp / "www", *probes], capture_output=True, text=True, check=True, env=env).stdout
        self.assertLess(time.monotonic() - started, 1.9, "sondes lancées l'une après l'autre")
        self.assertEqual(
            sorted(line for line in out.splitlines() if line.startswith("service_check_up")),
            sorted(f'service_check_up{{service="website",check="{name}"}} {up}' for name, up in (
                ("/en/", 1), ("/ferme/", 0), ("adresse publique de proxyA", 0), ("adresse publique de proxyB", 0), ("nom public (DNS)", 1))))
        calls = log.read_text()
        self.assertIn("--resolve www.example.org:443:127.0.0.1 https://www.example.org/en/", calls)
        # Le nom public passe par le DNS : aucune adresse imposée.
        self.assertIn("-o /dev/null https://www.example.org/\n", calls)


if __name__ == "__main__":
    unittest.main()
