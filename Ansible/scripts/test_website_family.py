#!/usr/bin/env python3
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
"""Tests of the `website` family WITHOUT any host nor Cloudflare: packing (identifier, refusals), the content check read by svcprobe, and
the move of the public name to Cloudflare Pages against a fake API — above all, that a failed move puts the former DNS record back.

    python3 -I Ansible/scripts/test_website_family.py -v
"""

import copy
import hashlib
import http.server
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock

ROLES = pathlib.Path(__file__).resolve().parent.parent / "playbooks" / "roles"
PACK = ROLES / "website-install" / "files" / "pack.py"
COLLECTOR = ROLES / "website-monitoring" / "files" / "website-metrics.py"
NAME = "www.example.org"
TARGET = "site-x1.pages.dev"
# Le projet du site publie aussi sans FleetForge (deploy.sh) : sa liste d'empreintes doit être la même, sinon les sondes sonnent.
SITE_RELEASE = pathlib.Path(os.environ.get("WEBSITE_WORKSPACE") or pathlib.Path.home() / "Dev/Apps/web3c-site") / "scripts" / "release.mjs"
FORMER = {"id": "rec1", "type": "CNAME", "name": NAME, "content": "proxy.example.org", "proxied": False}


def load_collector():
    spec = importlib.util.spec_from_file_location("website_metrics", COLLECTOR)
    module = importlib.util.module_from_spec(spec)
    with mock.patch("sys.dont_write_bytecode", True):
        spec.loader.exec_module(module)
    return module


class Packing(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="website-test-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.dist = self.tmp / "dist"
        (self.dist / "en").mkdir(parents=True)
        (self.dist / "index.html").write_text("<h1>Accueil</h1>")
        (self.dist / "en" / "index.html").write_text("<h1>Home</h1>")

    def pack(self, out: str = "out", source: pathlib.Path | None = None) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-I", PACK, source or self.dist, self.tmp / out], capture_output=True, text=True)

    def test_same_content_same_identifier(self) -> None:
        first = self.pack("a")
        os.utime(self.dist / "index.html", (1, 1))
        self.assertRegex(first.stdout.strip(), r"\A[0-9a-f]{16}\Z")
        self.assertEqual(first.stdout, self.pack("b").stdout)
        (self.dist / "index.html").write_text("<h1>Autre</h1>")
        self.assertNotEqual(first.stdout, self.pack("c").stdout)

    def test_an_unpacked_archive_gives_the_same_identifier(self) -> None:
        first = self.pack("a").stdout
        with tarfile.open(self.tmp / "a" / "site.tar.gz") as tar:
            tar.extractall(self.tmp / "again", filter="data")
        self.assertEqual(first, self.pack("b", self.tmp / "again").stdout)

    def test_the_published_list_is_the_manifest_and_does_not_count_itself(self) -> None:
        first = self.pack("a").stdout
        self.assertEqual((self.dist / "pages.sha256").read_bytes(), (self.tmp / "a" / "manifest.sha256").read_bytes())
        (self.dist / "pages.sha256").write_text("périmée")
        self.assertEqual(first, self.pack("b").stdout)
        self.assertEqual((self.dist / "pages.sha256").read_bytes(), (self.tmp / "b" / "manifest.sha256").read_bytes())
        with tarfile.open(self.tmp / "b" / "site.tar.gz") as tar:
            self.assertEqual(tar.getnames().count("pages.sha256"), 1)

    @unittest.skipUnless(shutil.which("node") and SITE_RELEASE.exists(), "projet du site absent")
    def test_the_site_project_writes_the_same_list(self) -> None:
        for name in ("app/privacy.en.html", "app/Liste.m3u", "_headers", "404.html", "a-b/index.html", "a/index.html"):
            (self.dist / name).parent.mkdir(exist_ok=True)
            (self.dist / name).write_text(f"<body><!--email_off-->é {name}<!--/email_off--></body>")
        expected = self.pack().stdout
        listed = (self.dist / "pages.sha256").read_bytes()
        (self.tmp / "scripts").mkdir()
        shutil.copy(SITE_RELEASE, self.tmp / "scripts" / "release.mjs")
        done = subprocess.run(["node", self.tmp / "scripts" / "release.mjs", "write"], capture_output=True, text=True)
        self.assertEqual((done.stderr, done.stdout), ("", expected))
        self.assertEqual((self.dist / "pages.sha256").read_bytes(), listed)

    def test_the_markers_cloudflare_removes_do_not_count(self) -> None:
        plain = self.pack("a").stdout
        (self.dist / "index.html").write_text("<!--email_off--><h1>Accueil</h1><!--/email_off-->")
        self.assertEqual(plain, self.pack("b").stdout)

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

    def test_the_collector_reads_what_the_packing_wrote(self) -> None:
        (self.dist / "app").mkdir()
        (self.dist / "app" / "privacy.en.html").write_text("p")
        (self.dist / "app" / "list.m3u").write_text("m")
        for hidden in ("_headers", "_redirects", "404.html"):
            (self.dist / hidden).write_text("x")
        release = self.pack().stdout.strip()
        found, served = load_collector().parse_list((self.dist / "pages.sha256").read_bytes())
        self.assertEqual(found, release)
        self.assertEqual(sorted(served), ["/", "/app/list.m3u", "/app/privacy.en", "/en/"])
        self.assertEqual(served["/app/privacy.en"], hashlib.sha256(b"p").hexdigest())


class Collector(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="website-test-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.manifest = self.tmp / "pages.sha256"
        self.manifest.write_text("".join(f"{hashlib.sha256(name.encode()).hexdigest()}  {name}\n" for name in ("index.html", "en/index.html")))

    def run_with(self, answers: dict[str, tuple[int, str]], *args: str) -> tuple[int, str]:
        """Lance le vrai script avec une fausse lecture réseau : { chemin: (code, corps) }, `lent` : ne répond jamais."""
        script = (
            "import hashlib, runpy, sys, time, json\n"
            f"answers = json.loads({json.dumps(json.dumps(answers))})\n"
            "import http.client\n"
            "class Answer:\n"
            "    def __init__(self, status, body): self.status, self.body = status, body\n"
            "    def read(self): return self.body.encode()\n"
            "def request(self, method, path, headers=None): self.asked = path\n"
            "def getresponse(self):\n"
            "    status, body = answers.get(self.asked, (0, ''))\n"
            "    if body == 'lent': time.sleep(60)\n"
            "    if not status: raise OSError('muet')\n"
            "    return Answer(status, body)\n"
            "http.client.HTTPConnection.request = request\n"
            "http.client.HTTPConnection.getresponse = getresponse\n"
            f"sys.argv = {[str(COLLECTOR), *args]!r}\n"
            f"runpy.run_path({str(COLLECTOR)!r}, run_name='__main__')\n")
        done = subprocess.run([sys.executable, "-I", "-c", script], capture_output=True, text=True, timeout=30)
        self.assertEqual(done.stderr, "")
        return done.returncode, done.stdout

    def test_down_altered_and_intact_are_told_apart(self) -> None:
        started = time.monotonic()
        code, out = self.run_with(
            {"/pages.sha256": (200, self.manifest.read_text()), "/": (200, "index.html"), "/en/": (200, "altéré"), "/ferme/": (403, ""),
             "/ancien.html": (308, ""), "/lent/": (200, "lent"), "/ajout/": (200, "absente de la liste")},
            NAME, *[part for path in ("/", "/en/", "/ferme/", "/ancien.html", "/lent/", "/ajout/") for part in (path, "-", NAME, path)],
            'nu "x"', "192.0.2.1", "example.org", "/")
        self.assertLess(time.monotonic() - started, 8, "une lecture muette retient le relevé")
        self.assertEqual(code, 0)
        self.assertEqual(
            sorted(line for line in out.splitlines() if line.startswith("service_check_up")),
            sorted(f'service_check_up{{service="website",check="{name}"}} {up}' for name, up in (
                ("empreintes publiées", 1), ("/ajout/", 1), ("contenu de /ajout/", 0),
                ("/", 1), ("contenu de /", 1), ("/en/", 1), ("contenu de /en/", 0), ("/ferme/", 0), ("/ancien.html", 1), ("/lent/", 0),
                # Adresse imposée : c'est la redirection d'un proxy, pas une page du site.
                ("nu x", 1))))

    def test_without_a_list_nothing_is_compared_and_it_shows(self) -> None:
        for answer in ((404, "<h1>Introuvable</h1>"), (200, "<h1>Accueil</h1>"), (200, ""), (0, ""), (200, "lent")):
            with self.subTest(answer):
                out = self.run_with({"/pages.sha256": answer, "/": (200, "index.html")}, NAME, "/", "-", NAME, "/")[1]
                self.assertIn('website_release_info{release="inconnue"} 1', out)
                self.assertIn('check="empreintes publiées"} 0', out)
                self.assertIn('check="/"} 1', out)
                self.assertNotIn("contenu de", out)

    def test_all_names_every_difference(self) -> None:
        code, out = self.run_with({"/": (200, "index.html"), "/en/": (200, "en/index.html")}, "--all", str(self.manifest), NAME)
        self.assertEqual((code, out.strip()), (0, f"2 fichiers identiques sur {NAME}"))
        code, _out = self.run_with({"/": (200, "<!--email_off-->index.html"), "/en/": (200, "en/index.html")}, "--all", str(self.manifest), NAME)
        self.assertEqual(code, 0)
        code, out = self.run_with({"/": (200, "autre"), "/en/": (522, "")}, "--all", str(self.manifest), NAME)
        self.assertEqual((code, out.splitlines()), (1, ["/ : différent de ce qui a été construit", "/en/ : code 522"]))
        self.assertEqual(self.run_with({}, "--all", str(self.tmp / "absent"), NAME)[0], 1)


class FakeCloudflare:
    """Zone, enregistrement DNS et projet Pages en mémoire ; note chaque écriture."""

    def __init__(self, record: dict | None, activates: bool) -> None:
        self.records = [copy.deepcopy(record)] if record else []
        self.domains: dict[str, str] = {}
        self.activates = activates
        self.writes: list[str] = []
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def answer(self, code: int, result: object) -> None:
                body = json.dumps({"success": code < 400, "result": result}).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def handle_any(self) -> None:
                size = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(size) or "{}") if size else {}
                self.answer(*fake.route(self.command, self.path, body))

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any

            def log_message(self, *_args: object) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def route(self, method: str, path: str, body: dict) -> tuple[int, object]:
        if path.startswith("/zones?"):
            return 200, [{"id": "z1", "account": {"id": "a1"}}]
        if "/dns_records" in path:
            if method == "GET":
                return 200, self.records
            self.writes.append(f"{method} dns {body.get('content', '')}".strip())
            if method == "DELETE":
                self.records = []
            else:
                self.records = [{"id": "rec1", **body}]
            return 200, {}
        if "/domains" in path:
            name = path.rsplit("/", 1)[-1]
            if method == "POST":
                self.writes.append("POST domain")
                self.domains[body["name"]] = "pending"
                return 200, {"status": "pending"}
            if name not in self.domains:
                return 404, None
            if method == "DELETE":
                self.writes.append("DELETE domain")
                del self.domains[name]
                return 200, None
            # Comme Cloudflare : le nom ne s'active que si le DNS pointe sur le projet.
            if self.activates and self.records and self.records[0]["content"] == TARGET:
                self.domains[name] = "active"
            return 200, {"status": self.domains[name]}
        return 200, {"subdomain": TARGET}


@unittest.skipUnless(shutil.which("ansible-playbook"), "ansible-playbook absent")
class PublicName(unittest.TestCase):
    def play(self, fake: FakeCloudflare, tasks: list[dict], *args: str, served: int = 0, **extra: object) -> subprocess.CompletedProcess:
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="website-test-"))
        self.addCleanup(shutil.rmtree, tmp)
        self.addCleanup(fake.server.shutdown)
        (tmp / "ansible.cfg").write_text("[defaults]\n")
        (tmp / "checker.py").write_text(f"import sys\nprint('contenu lu')\nsys.exit({served})\n")
        (tmp / "play.json").write_text(json.dumps([{
            "hosts": "localhost", "connection": "local", "gather_facts": False,
            "vars": {
                "ansible_python_interpreter": "{{ ansible_playbook_python }}", "ansible_roles": ["website"], "parc_name": "test",
                "domain_name": "example.org", "website_hostname": NAME, "website_pages_token": "p", "website_dns_token": "d",
                "website_cloudflare_api": fake.url, "website_domain_retries": 1, "website_pack_dir": {"path": str(tmp)}},
            "tasks": tasks}]))
        done = subprocess.run(
            ["ansible-playbook", "-i", "localhost,", tmp / "play.json", "-e", json.dumps({"website_checker": str(tmp / "checker.py"), **extra}), *args],
            capture_output=True, text=True, cwd=tmp,
            env={**os.environ, "ANSIBLE_ROLES_PATH": str(ROLES), "ANSIBLE_CONFIG": str(tmp / "ansible.cfg"), "ANSIBLE_NOCOLOR": "1"})
        self.assertNotIn(done.returncode, (4, 5), done.stderr)
        return done

    @staticmethod
    def install(name: str) -> dict:
        return {"include_role": {"name": "website-install", "tasks_from": name, "public": True}}

    def move(self, fake: FakeCloudflare, *args: str, **kwargs: object) -> subprocess.CompletedProcess:
        return self.play(fake, [self.install("project"), self.install("domain")], *args, **kwargs)

    def test_the_name_moves_then_stays(self) -> None:
        fake = FakeCloudflare(FORMER, activates=True)
        done = self.move(fake)
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertEqual(fake.writes, ["POST domain", f"PUT dns {TARGET}"])
        self.assertEqual((fake.records[0]["content"], fake.records[0]["proxied"]), (TARGET, True))
        self.assertEqual(self.move(fake).returncode, 0)
        self.assertEqual(len(fake.writes), 2, "une seconde publication ne doit rien réécrire")

    def test_a_name_cloudflare_never_activates_goes_back(self) -> None:
        fake = FakeCloudflare(FORMER, activates=False)
        done = self.move(fake)
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(fake.writes, ["POST domain", f"PUT dns {TARGET}", "PUT dns proxy.example.org"])
        self.assertEqual((fake.records[0]["content"], fake.records[0]["proxied"]), ("proxy.example.org", False))
        self.assertIn("est remis", done.stdout)

    def test_an_altered_public_site_goes_back(self) -> None:
        fake = FakeCloudflare(FORMER, activates=True)
        with self.patched_waits():
            done = self.move(fake, served=1)
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(fake.records[0]["content"], "proxy.example.org")
        self.assertIn("contenu lu", done.stdout)

    def patched_waits(self):
        """Copie des rôles avec des attentes nulles : la comparaison échoue douze fois avant le retour arrière."""
        copy_dir = pathlib.Path(tempfile.mkdtemp(prefix="website-roles-"))
        self.addCleanup(shutil.rmtree, copy_dir)
        for role in ("website-install", "website-monitoring"):
            shutil.copytree(ROLES / role, copy_dir / role)
        domain = copy_dir / "website-install" / "tasks" / "domain.yml"
        domain.write_text(domain.read_text().replace("delay: 5", "delay: 0"))
        return mock.patch.dict(globals(), {"ROLES": copy_dir})

    def test_a_new_name_that_fails_leaves_nothing(self) -> None:
        fake = FakeCloudflare(None, activates=False)
        self.assertNotEqual(self.move(fake).returncode, 0)
        self.assertEqual(fake.records, [])

    def test_a_name_that_is_not_an_alias_is_refused(self) -> None:
        fake = FakeCloudflare({**FORMER, "type": "A", "content": "192.0.2.1"}, activates=True)
        self.assertNotEqual(self.move(fake).returncode, 0)
        self.assertEqual(fake.writes, [])

    def test_check_mode_writes_nothing(self) -> None:
        fake = FakeCloudflare(FORMER, activates=True)
        done = self.move(fake, "--check")
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertEqual(fake.writes, [])

    def test_removal_is_confirmed_and_spares_a_foreign_record(self) -> None:
        remove = [{"include_role": {"name": "website-remove"}}]
        fake = FakeCloudflare({**FORMER, "content": TARGET, "proxied": True}, activates=True)
        fake.domains[NAME] = "active"
        self.assertNotEqual(self.play(fake, remove).returncode, 0)
        self.assertEqual(fake.writes, [])
        done = self.play(fake, remove, website_drop_app_pages=True)
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertEqual(fake.writes, ["DELETE dns", "DELETE domain"])
        other = FakeCloudflare(FORMER, activates=True)
        self.assertEqual(self.play(other, remove, website_drop_app_pages=True).returncode, 0)
        self.assertEqual(other.writes, [])


if __name__ == "__main__":
    unittest.main()
