"""`vault-show.sh <parc> <variable>` : la vraie valeur, jamais un masque.

ansible-core 2.22 remplace les valeurs du vault par `$REDACTED$` dans la sortie
de `debug` : les commandes documentées affichaient ce masque sans erreur. Le test
chiffre des valeurs factices avec un mot de passe factice, dans un arbre
temporaire : ni le vault réel ni les group_vars du parc ne sont lus.

FleetForge — Copyright © 2025 Stéphane VAXELAIRE
SPDX-License-Identifier: MIT — see LICENSE
"""

import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "vault-show.sh")

FIRST = "pr3mier $ecret 'é\""
SECOND = "second-secret"


@unittest.skipUnless(shutil.which("ansible-vault"), "ansible-vault absent")
class VaultShowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="vault-show-")
        cls.addClassCleanup(shutil.rmtree, cls.tmp, True)
        shutil.copy(SCRIPT, cls.tmp)
        cls.write("vault-pass", "mot de passe factice\n")
        cls.write("ansible.cfg", "[defaults]\nvault_password_file = ./vault-pass\n")
        os.makedirs(os.path.join(cls.tmp, "playbooks", "group_vars"))
        # Deux blocs qui se suivent, l'un préfixe du nom de l'autre, et un en fin de fichier.
        cls.write(
            "playbooks/group_vars/demo.yml",
            "parc_name: demo\n"
            "# app_password: commentaire\n"
            + cls.encrypt("app_password_other", SECOND)
            + cls.encrypt("app_password", FIRST)
            + "plain_value: visible\n"
            + "nested:\n  app_nested: valeur\n"
            + cls.encrypt("last_password", SECOND).rstrip("\n"),
        )

    @classmethod
    def write(cls, path, content):
        with open(os.path.join(cls.tmp, path), "w", encoding="utf-8") as handle:
            handle.write(content)

    @classmethod
    def encrypt(cls, name, value):
        out = subprocess.run(
            ["ansible-vault", "encrypt_string", "--stdin-name", name],
            input=value, capture_output=True, text=True, check=True, cwd=cls.tmp,
        )
        return out.stdout.rstrip("\n") + "\n"

    def show(self, *arguments):
        # Lancé d'un AUTRE répertoire : le script doit retrouver ansible.cfg seul.
        return subprocess.run(
            [os.path.join(self.tmp, "vault-show.sh"), *arguments],
            capture_output=True, text=True, cwd="/", stdin=subprocess.DEVNULL,
        )

    def test_prints_the_exact_value(self):
        for name, value in (("app_password", FIRST), ("app_password_other", SECOND), ("last_password", SECOND)):
            with self.subTest(name=name):
                out = self.show("demo", name)
                self.assertEqual((out.returncode, out.stdout), (0, value), out.stderr)

    def test_refuses_what_is_not_a_vaulted_variable(self):
        for name in ("absent", "app_pass", "plain_value", "nested", "app_nested"):
            with self.subTest(name=name):
                out = self.show("demo", name)
                self.assertEqual((out.returncode, out.stdout), (1, ""))
                self.assertIn(name, out.stderr)

    def test_refuses_bad_arguments(self):
        for arguments in ((), ("demo",), ("inconnu", "app_password"), ("../demo", "app_password"), ("demo", "app_.*")):
            with self.subTest(arguments=arguments):
                out = self.show(*arguments)
                self.assertEqual((out.returncode, out.stdout), (2, ""))

    def test_wrong_vault_password_is_an_error(self):
        self.write("vault-pass", "autre\n")
        self.addCleanup(self.write, "vault-pass", "mot de passe factice\n")
        out = self.show("demo", "app_password")
        self.assertNotEqual(out.returncode, 0)
        self.assertEqual(out.stdout, "")


if __name__ == "__main__":
    unittest.main()
