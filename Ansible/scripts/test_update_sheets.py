#!/usr/bin/env python3
#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""Contrôle des fiches de mise à jour (playbooks/updates/, format : README.md « Mises à jour »), sur les seuls fichiers publics :
python3 -I Ansible/scripts/test_update_sheets.py -v (PyYAML requis : celui d'Ansible).

Un lecteur strict (le hub d'AgentHub) refuse une fiche ENTIÈRE pour un champ inconnu ou mal formé : les mêmes règles sont ici."""
import os
import re
import unittest

import yaml

ANSIBLE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLAYBOOKS = os.path.join(ANSIBLE, "playbooks")
UPDATES = os.path.join(PLAYBOOKS, "updates")
OWN_APPS = "_own-apps.yml"
FAMILIES_RS = os.path.join(os.path.dirname(ANSIBLE), "crates/fleetforge-core/src/families.rs")
RO_GATE = os.path.join(PLAYBOOKS, "roles/readonly-user-install/files/ro-gate.py")

FIELDS = {"id", "label", "roles", "pin", "upstream", "tag", "probe", "apply", "order", "after", "cuts", "data", "line", "rollback",
          "hold", "health", "attended", "notes"}
UPSTREAM = {"github_release": "repo", "github_tags": "repo", "docker": "image", "crates": "crate", "npm": "package",
            "endoflife": "product", "apt": None, "none": None}
ID = r"[a-z0-9][a-z0-9-]{0,47}"
KEY = r"[A-Za-z_][A-Za-z0-9_]{0,63}"
TAG = r"[A-Za-z0-9_.-]{1,64}"
MAX_TEXT, MAX_SHEET = 1000, 32 * 1024


class Loader(yaml.SafeLoader):
    """Les étiquettes d'Ansible (`!unsafe`, `!vault`) ne comptent pas ici."""


Loader.add_multi_constructor("!", lambda loader, suffix, node: None)


def read(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def load(path):
    return yaml.load(read(path), Loader)


def sheet_files():
    return sorted(name for name in os.listdir(UPDATES) if not name.startswith("_"))


def sheets():
    return {name[:-4]: load(os.path.join(UPDATES, name)) for name in sheet_files()}


def own_apps():
    return load(os.path.join(UPDATES, OWN_APPS))["roles"]


def families():
    """Les familles d'inventaire : un `deploy-<famille>.yml`, sauf ceux que FleetForge dit ne pas en être (families.rs)."""
    listed = re.search(r"NOT_FAMILIES: &\[&str\] = &\[(.*?)\];", read(FAMILIES_RS), re.S).group(1)
    excluded = set(re.findall(r'^\s*"([a-z0-9-]+)"', listed, re.M))
    found = {m.group(1) for m in (re.fullmatch(r"deploy-(.+)\.yml", name) for name in os.listdir(PLAYBOOKS)) if m}
    return found - excluded


def problems(name, sheet):
    """Ce que le lecteur strict refuserait dans une fiche."""
    out = []

    def need(ok, what):
        if not ok:
            out.append(what)

    def match(value, pattern, what):
        need(isinstance(value, (str, int)) and not isinstance(value, bool) and re.fullmatch(pattern, str(value)), what)

    def every(value, pattern, what):
        need(value is None or isinstance(value, list) and len(value) <= 40, what)
        for entry in value or []:
            match(entry, pattern, what)

    need(re.fullmatch(ID, name) and sheet.get("id") == name, "id")
    need(not set(sheet) - FIELDS, f"champ inconnu {sorted(set(sheet) - FIELDS)}")
    for key in ("label", "hold", "notes"):
        need(sheet.get(key) is None or isinstance(sheet[key], str) and 0 < len(sheet[key].strip()) and len(sheet[key]) <= MAX_TEXT, key)
    need(sheet.get("label"), "label")
    need(sheet.get("roles"), "roles")
    every(sheet.get("roles"), r"\*|" + TAG, "roles")
    every(sheet.get("after"), ID, "after")
    match(sheet.get("order"), r"\d{1,4}", "order")
    need(sheet.get("cuts") in ("none", "short", "long"), "cuts")
    need(sheet.get("rollback") in ("pin", "none"), "rollback")
    if sheet.get("line") is not None:
        need(isinstance(sheet["line"], str), "line : entre guillemets, `3.10` deviendrait 3.1")
        match(sheet["line"], r"\*|\d{1,5}(\.\d{1,5}){0,2}", "line")
        need(sheet["line"] != "0" or "`line: '0'`" in (sheet.get("notes") or ""), "line '0' : dire dans `notes` pourquoi ses mineures ne cassent rien")
    upstream = sheet.get("upstream") or {}
    need(upstream.get("type") in UPSTREAM, "upstream.type")
    named = UPSTREAM.get(upstream.get("type"))
    need(set(upstream) == ({"type", named} if named else {"type"}), "upstream : champs")
    if named:
        match(upstream.get(named), r"[A-Za-z0-9@][A-Za-z0-9@._/-]{0,199}", f"upstream.{named}")
    if sheet.get("tag") is not None:
        tag = sheet["tag"]
        need(isinstance(tag, str) and len(tag) <= 120 and not re.search(r"[+*}]\)?[+*{]|\(\?[=!<]|\\[1-9]", tag), "tag trop complexe")
        need(re.compile(tag).groups == 1, "tag : un groupe, le numéro")
    probe = sheet.get("probe") or {}
    need(probe.get("kind") in ("image", "binary", "package", "os"), "probe.kind")
    if probe.get("kind") == "os":
        need(not sheet.get("pin") and set(probe) == {"kind"}, "probe os : ni pin ni match")
    else:
        match(probe.get("match"), r"[A-Za-z0-9][A-Za-z0-9._/@:+-]{0,199}", "probe.match")
    pin = sheet.get("pin")
    if pin is not None:
        need(set(pin) == {"file", "key", "form"} and pin.get("form") in ("version", "image", "ref"), "pin")
        match(pin.get("file"), r"playbooks/roles/[A-Za-z0-9_-]{1,64}/defaults/main\.yml", "pin.file : le défaut d'un rôle")
        match(pin.get("key"), KEY, "pin.key")
    need(sheet.get("rollback") != "pin" or pin, "rollback pin sans épingle")
    apply = sheet.get("apply")
    if apply is not None:
        need(not set(apply) - {"playbook", "tags", "skip_tags", "vars"}, "apply : champs")
        match(apply.get("playbook"), r"[A-Za-z0-9_-]{1,100}\.yml", "apply.playbook")
        every(apply.get("tags"), TAG, "apply.tags")
        every(apply.get("skip_tags"), TAG, "apply.skip_tags")
        for key, value in (apply.get("vars") or {}).items():
            match(key, KEY, "apply.vars")
            match(value, r"[A-Za-z0-9_./:@-]{1,200}", f"apply.vars.{key}")
    data = sheet.get("data")
    if data is not None:
        need(set(data) == {"backup"}, "data : { backup: <série sans étiquettes> | null }")
        need(data.get("backup") is None or re.fullmatch(r"[A-Za-z_:][A-Za-z0-9_:]{0,120}", str(data["backup"])), "data.backup")
    attended = sheet.get("attended")
    if attended is not None:
        need(probe.get("kind") == "os" and isinstance(attended, dict), "attended : la fiche du système seulement")
        for role, why in attended.items():
            need(role in families(), f"attended : famille inconnue {role}")
            need(isinstance(why, str) and 0 < len(why.strip()) and len(why) <= MAX_TEXT, f"attended.{role} : la raison")
    health = sheet.get("health")
    if health is not None:
        match(health.get("http"), r"\d{2,5}", "health.http")
        match(health.get("path", "/"), r"/[A-Za-z0-9._~/-]{0,200}", "health.path")
    return out


def pinned(sheet):
    """Les valeurs des lignes `clé: valeur` du fichier de l'épingle : le hub en veut UNE, sur une ligne."""
    line = re.compile(rf"""^{sheet['pin']['key']}:[ \t]+(["']?)([^"'\s#][^"'\s]*)\1[ \t]*(?:#.*)?$""", re.M)
    return [m.group(2) for m in line.finditer(read(os.path.join(ANSIBLE, sheet["pin"]["file"])))]


def raw_tag(sheet):
    """L'étiquette amont que porte l'épingle, `None` pour un simple numéro."""
    value = pinned(sheet)[0]
    if sheet["pin"]["form"] == "image":
        return value.split("@")[0].rpartition(":")[2]
    return value if sheet["pin"]["form"] == "ref" else None


def names(value):
    return [name.strip() for name in value.split(",")] if isinstance(value, str) else value or []


def tags_of(path, seen=None):
    """Les tags posés dans un playbook et dans tous les rôles qu'il joue, inclus compris."""
    seen = set() if seen is None else seen
    found = set()

    def role(name):
        folder = os.path.join(PLAYBOOKS, "roles", str(name), "tasks")
        if name in seen or not os.path.isdir(folder):
            return
        seen.add(name)
        for entry in os.listdir(folder):
            if entry.endswith(".yml"):
                walk(load(os.path.join(folder, entry)))

    def walk(node):
        if isinstance(node, list):
            for entry in node:
                walk(entry)
        elif isinstance(node, dict):
            found.update(names(node.get("tags")))
            for entry in node.get("roles") or []:
                role(entry.get("role") or entry.get("name") if isinstance(entry, dict) else entry)
            for key, value in node.items():
                if re.fullmatch(r"(ansible\.builtin\.)?(include|import)_role", str(key)) and isinstance(value, dict):
                    role(value.get("name"))
                elif re.fullmatch(r"(ansible\.builtin\.)?import_playbook", str(key)):
                    found.update(tags_of(os.path.join(PLAYBOOKS, value), seen))
                walk(value)

    walk(load(path))
    return found


def unfollowed(after):
    """Les fiches prises dans une boucle d'`after` (retire celles qui ne dépendent plus de rien, jusqu'à épuisement)."""
    left = {name: set(names) for name, names in after.items()}
    while True:
        free = [name for name, needs in left.items() if not needs & set(left)]
        if not free:
            return sorted(left)
        for name in free:
            del left[name]


class SheetTests(unittest.TestCase):
    def each(self, check):
        for name, sheet in sheets().items():
            with self.subTest(sheet=name):
                check(name, sheet)

    def test_every_sheet_is_read_by_a_strict_reader(self):
        for file in sheet_files():
            self.assertRegex(file, rf"^{ID}\.yml$")
            self.assertLessEqual(len(read(os.path.join(UPDATES, file))), MAX_SHEET, file)
        self.each(lambda name, sheet: self.assertEqual(problems(name, sheet), []))

    def test_a_pin_is_one_line_and_the_role_uses_it(self):
        seen = {}

        def check(name, sheet):
            pin = sheet.get("pin")
            if not pin:
                return
            self.assertEqual(len(pinned(sheet)), 1, f"{pin['key']} : une seule ligne `clé: valeur` dans {pin['file']}")
            self.assertNotIn((pin["file"], pin["key"]), seen, "épingle déjà suivie par une autre fiche")
            seen[(pin["file"], pin["key"])] = name
            role = os.path.join(ANSIBLE, os.path.dirname(os.path.dirname(pin["file"])))
            code = "".join(re.sub(r"(?m)^\s*#.*$", "", read(os.path.join(folder, f))) for folder, _, files in os.walk(role) for f in files)
            uses = len(re.findall(rf"\b{pin['key']}\b", code)) - 1
            self.assertGreater(uses, 0, f"{pin['key']} n'est lu nulle part dans son rôle : la changer ne ferait rien")

        self.each(check)

    def test_the_pinned_value_is_a_version_of_its_upstream(self):
        def check(_, sheet):
            if not sheet.get("hold") and sheet.get("pin") and raw_tag(sheet) is not None:
                self.assertRegex(raw_tag(sheet), sheet.get("tag") or r"^v?\d", "`tag` ne reconnaît pas la version épinglée")

        self.each(check)

    def test_what_is_applied_exists(self):
        def check(_, sheet):
            apply = sheet.get("apply")
            if not apply:
                self.assertTrue(sheet.get("hold"), "ni playbook, ni raison (`hold`)")
                return
            path = os.path.join(PLAYBOOKS, apply["playbook"])
            self.assertTrue(os.path.isfile(path), apply["playbook"])
            missing = set(names(apply.get("tags")) + names(apply.get("skip_tags"))) - tags_of(path)
            self.assertEqual(missing, set(), f"tags absents de {apply['playbook']}")

        self.each(check)

    def test_what_runs_by_itself_can_be_read_afterwards(self):
        """Une version posée sans pouvoir être relue passerait pour un échec, ou pour une réussite, au hasard."""
        gate = re.search(r"^BINARIES = \((.*?)^UNIT_NODE = ", read(RO_GATE), re.S | re.M).group(1)
        known = set(re.findall(r'^    \("([a-z_-]+)"', gate, re.M))

        def check(_, sheet):
            if not sheet.get("hold") and sheet["probe"]["kind"] == "binary":
                self.assertIn(sheet["probe"]["match"], known, "absent de BINARIES / UNIT_NODES (ro-gate.py)")

        self.each(check)

    def test_the_order_has_no_loop(self):
        after = {name: sheet.get("after") or [] for name, sheet in sheets().items()}
        self.assertEqual({x for entries in after.values() for x in entries} - set(after), set(), "`after` nomme une fiche absente")
        self.assertEqual(unfollowed(after), [])

    def test_every_family_has_its_sheet(self):
        followed = {role for sheet in sheets().values() for role in sheet["roles"]} - {"*"}
        self.assertEqual(families() - followed - set(own_apps()), set(),
                         f"famille sans fiche : en écrire une dans playbooks/updates/, ou l'ajouter à {OWN_APPS} si elle est à nous")
        self.assertEqual((followed | set(own_apps())) - families(), set(), "famille inconnue (aucun deploy-<famille>.yml)")

    def test_nothing_of_a_real_fleet(self):
        """Le dépôt est public : pas d'adresse, et rien qui ne soit lu d'un fichier privé."""
        for name in os.listdir(UPDATES):
            text = read(os.path.join(UPDATES, name))
            self.assertNotRegex(text, r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", name)
            self.assertNotRegex(text, r"(file|vars): .*(group_vars|host_vars|\.private)", name)


class ReaderTests(unittest.TestCase):
    GOOD = {"id": "x", "label": "X", "roles": ["x"], "upstream": {"type": "github_release", "repo": "a/b"}, "tag": r"^v(\d+)$",
            "probe": {"kind": "binary", "match": "x"}, "order": 1, "cuts": "none", "rollback": "none"}

    def test_a_malformed_sheet_is_refused(self):
        self.assertEqual(problems("x", self.GOOD), [])
        self.assertEqual(problems("x", {**self.GOOD, "line": "0", "notes": "`line: '0'` : parce que."}), [])
        for change in ({"id": "y"}, {"role": ["x"]}, {"roles": []}, {"cuts": "maybe"}, {"rollback": "pin"}, {"line": 3.1}, {"line": "0"}, {"tag": r"^v(\d+)+$"},
                       {"upstream": {"type": "docker", "repo": "a/b"}}, {"upstream": {"type": "docker"}}, {"probe": {"kind": "binary"}},
                       {"pin": {"file": "playbooks/group_vars/x.yml", "key": "k", "form": "version"}}, {"order": None}, {"notes": "a" * 1001},
                       {"data": {"backup": 'serie{backup="x"}'}}, {"apply": {"playbook": "../x.yml"}},
                       {"apply": {"playbook": "x.yml", "vars": {"a": "b; c"}}}):
            with self.subTest(change=change):
                self.assertNotEqual(problems("x", {**self.GOOD, **change}), [])

    def test_a_loop_is_found(self):
        self.assertEqual(unfollowed({"a": [], "b": ["a"], "c": ["d"], "d": ["c"]}), ["c", "d"])


if __name__ == "__main__":
    unittest.main()
