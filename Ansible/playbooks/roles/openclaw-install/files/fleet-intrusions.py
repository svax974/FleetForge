#!/usr/bin/env python3
#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""Le détail des intrusions, à la demande de l'administrateur (commande Telegram `/intrusions`).

    fleet-intrusions.py CONFIG CANAL EXPÉDITEUR CONVERSATION "texte après /intrusions"

Le détail (adresses, comptes) ne doit atteindre ni le modèle ni son fournisseur. Chaque machine est lue par sa
passerelle en lecture seule et le texte part DIRECTEMENT par l'API de Telegram : OpenClaw recopie les réponses de ses
commandes dans la conversation que le modèle relit, la commande ne lui rend donc qu'un accusé sans contenu.
"""
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fleet_common import RESERVED, refused_caller

KINDS = {
    "ssh_login_unknown_source": "connexion SSH réussie depuis une source inconnue",
    "new_account": "nouveau compte",
    "new_privilege": "nouveau privilège",
    "authorized_keys_changed": "clés SSH modifiées",
    "new_listening_port": "nouveau port en écoute",
    "website_altered": "site web altéré",
}
FIELDS = {"ip": "adresse", "account": "compte", "user": "utilisateur", "method": "méthode", "group": "groupe",
          "path": "fichier", "fp": "clé", "sha": "somme", "port": "port", "process": "processus", "why": "motif"}
STALE_S = 1800
# Telegram refuse au-delà de 4096 caractères ; un envoi borné reste lisible.
MESSAGE_LIMIT = 3800
MAX_MESSAGES = 4
# Une machine compromise répond ce qu'elle veut : sa part est bornée, elle ne pousse pas les autres hors du message.
MAX_ROWS = 100
MAX_LINE = 500
MAX_PER_MACHINE = 6
NO_REPLY = "⚠️ N'utilisez pas « Répondre » sur ce message : le texte cité irait au modèle."


def audit(conf: dict, line: str) -> None:
    path = Path(conf["log_file"])
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(f"{time.strftime('%F %T')} {line}\n")


# === Lecture =================================================================

def parse(output: str) -> list:
    """Les lignes `<sujet> clé=valeur…` du verbe `security` ; ses valeurs ne contiennent aucun espace."""
    rows = []
    for line in output.splitlines()[:MAX_ROWS]:
        line = line[:MAX_LINE]
        words = line.split("#", 1)[0].split() if line.startswith("security ") else line.split()
        if words and not words[0].startswith("#"):
            rows.append((words[0], dict(w.split("=", 1) for w in words[1:] if "=" in w)))
    return rows


def read(conf: dict, host: str):
    """Le relevé d'une machine, ou None si elle n'a pas répondu : jamais pris pour du calme."""
    try:
        res = subprocess.run([conf.get("ssh", "/usr/bin/ssh"), "-F", conf["ssh_config"], "--", host, "security"],
                             capture_output=True, text=True, errors="replace", timeout=45, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    rows = parse(res.stdout)
    return rows if res.returncode == 0 and rows and rows[0][0] == "security" else None


def read_all(conf: dict) -> list:
    """(noms de la machine, relevé) : une machine à plusieurs noms n'est lue qu'une fois."""
    with ThreadPoolExecutor(max_workers=8) as pool:
        return list(zip(conf["machines"], pool.map(lambda names: read(conf, names[0]), conf["machines"])))


def label(names: list) -> str:
    return names[0] if len(names) == 1 else f"{names[0]} ({', '.join(names[1:])})"


# === Rédaction ===============================================================

def stamp(value: str) -> str:
    """`2026-12-31T08:00Z` → `31/12 08:00`."""
    return f"{value[8:10]}/{value[5:7]} {value[11:16]}" if len(value) >= 16 else value


def number(value) -> int:
    """Une valeur illisible vaut zéro : une réponse forgée ne fait pas tomber le résumé du parc."""
    try:
        return int(str(value).rstrip("s") or 0)
    except ValueError:
        return 0


def fields(entry: dict) -> str:
    return " · ".join(f"{shown} {entry[key]}" for key, shown in FIELDS.items() if key in entry)


def findings(rows: list) -> list:
    out = []
    listed = {}
    for subject, entry in rows:
        if subject != "finding.detail":
            continue
        kind = entry.get("kind", "?")
        listed[kind] = listed.get(kind, 0) + 1
        out.append(f"• {KINDS.get(kind, kind)}\n  {fields(entry)}\n  du {stamp(entry.get('first', '-'))} au "
                   f"{stamp(entry.get('last', '-'))} UTC · {entry.get('events', '?')} fois")
    for subject, entry in rows:
        if subject == "finding":
            kind, count = entry.get("kind", "?"), number(entry.get("count", 0))
            if count > listed.get(kind, 0):
                out.append(f"• {KINDS.get(kind, kind)} : {count - listed.get(kind, 0)} de plus, non détaillés")
    return out


def health(rows: list) -> list:
    """Ce qui empêche de croire un « aucun constat » : relevé absent, ancien ou aveugle."""
    head = rows[0][1]
    if head.get("present") != "yes" or "error" in head:
        return ["aucun relevé"]
    out = []
    age = number(head.get("age", 0))
    if age > STALE_S:
        out.append(f"relevé vieux de {age // 60} min")
    blind = [entry.get("name", "?") for subject, entry in rows if subject == "source" and entry.get("ok") != "yes"]
    if blind:
        out.append("sources illisibles : " + ", ".join(blind))
    return out


def summary(conf: dict, reports: list) -> str:
    found, named, doubts, silent = [], [], [], []
    for names, rows in reports:
        if rows is None:
            silent.append(label(names))
            continue
        lines = findings(rows)
        if lines:
            if len(lines) > MAX_PER_MACHINE:
                lines = lines[:MAX_PER_MACHINE] + [f"… {len(lines) - MAX_PER_MACHINE} de plus, voir la machine."]
            found.append(f"▸ {label(names)}\n" + "\n".join(lines))
            named.append(names[0])
        doubts += [f"{label(names)} : {said}" for said in health(rows)]
    answered = len(reports) - len(silent)
    out = [f"🔎 Intrusions, parc {conf['parc']} : {answered} machines lues sur {len(reports)} surveillées"]
    # Les noms d'abord : un message tronqué les garde.
    out.append(f"⚠️ {len(named)} avec constats : {', '.join(named)}" if named else "Aucun constat sur les machines lues.")
    if silent:
        out.append("Sans réponse exploitable : " + ", ".join(silent))
    if doubts:
        out.append("À vérifier :\n" + "\n".join(doubts))
    out += found
    out.append("Tout sur une machine : /intrusions <machine>")
    if found:
        out.append("Changement légitime : deploy-intrusion-watch.yml --limit <machine> -e intrusion_accept=true")
    return "\n\n".join(out)


def detail(names: list, rows) -> str:
    if rows is None:
        return f"🔎 {label(names)} : pas de réponse de la machine."
    head = rows[0][1]
    of = lambda wanted: [entry for subject, entry in rows if subject == wanted]
    out = [f"🔎 {label(names)}"]
    doubts = health(rows)
    if head.get("present") == "yes":
        out.append(f"Surveillance depuis le {stamp(head.get('since', '-'))} UTC")
    out += [f"⚠️ {said}" for said in doubts]
    out.append("\n".join(["Constats :"] + findings(rows)) if findings(rows) else "Constats : aucun")
    attempts = [f"{a.get('category', '?')} {a.get('total', '?')}" for a in of("attempts")]
    if attempts:
        out.append("Tentatives repoussées : " + " · ".join(attempts))
    sources = [f"  {s.get('ip', '?')} : ssh {s.get('ssh', 0)}, pare-feu {s.get('firewall', 0)}, web {s.get('web', 0)}, "
               f"bannie {s.get('ban', 0)}" for s in of("source.top")]
    if sources:
        out.append("\n".join(["Adresses les plus actives :"] + sources))
    targeted = [f"{a.get('name', '?')} {a.get('count', '?')}" for a in of("account.targeted")]
    targeted += [f"autres {a.get('count', '?')}" for a in of("account.targeted.other")]
    if targeted:
        out.append("Comptes visés : " + " · ".join(targeted))
    accepted = [f"• {KINDS.get(a.get('kind'), a.get('kind', '?'))} ({a.get('how', '?')}, {stamp(a.get('when', '-'))})\n"
                f"  {fields(a)}" for a in of("accepted")]
    if accepted:
        out.append("\n".join(["Adoptés récemment :"] + accepted))
    return "\n\n".join(out)


# === Envoi ===================================================================

def chunks(text: str) -> list:
    """Découpé entre les lignes, chaque morceau dans la limite de Telegram."""
    parts, current = [], ""
    for line in text.splitlines():
        line = line[:MESSAGE_LIMIT]
        if current and len(current) + len(line) + 1 > MESSAGE_LIMIT:
            parts.append(current)
            current = ""
        current = f"{current}\n{line}" if current else line
    parts.append(current)
    if len(parts) > MAX_MESSAGES:
        parts = parts[:MAX_MESSAGES]
        parts[-1] += "\n… tronqué : demandez une machine à la fois."
    return parts


def bot_token(conf: dict) -> str:
    telegram = json.loads(Path(conf["openclaw_config"]).read_text())["channels"]["telegram"]
    account = telegram.get("accounts", {}).get(conf.get("account") or "default", {})
    return account.get("botToken") or telegram["botToken"]


def deliver(conf: dict, text: str) -> str:
    """Envoie à l'administrateur sans passer par OpenClaw. Rend la raison d'un échec, sinon une chaîne vide.

    La raison ne reprend jamais l'adresse appelée : elle porte le jeton du bot.
    """
    try:
        token = bot_token(conf)
        for part in chunks(text):
            # Le détail en bloc préformaté : un nom de processus ou un chemin choisi par un attaquant n'y devient ni
            # lien, ni commande, ni mention. Telegram compte en unités UTF-16.
            body = {"chat_id": conf["approver"], "text": f"{part}\n\n{NO_REPLY}",
                    "entities": [{"type": "pre", "offset": 0, "length": len(part.encode("utf-16-le")) // 2}],
                    "link_preview_options": {"is_disabled": True}}
            request = urllib.request.Request(
                f"{conf.get('api', 'https://api.telegram.org')}/bot{token}/sendMessage",
                data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(request, timeout=20) as response:
                if not json.load(response).get("ok"):
                    return "refusé par Telegram"
    except urllib.error.HTTPError as e:
        return f"HTTP {e.code}"
    except Exception as e:  # noqa: BLE001 — toute panne est dite, sans son message
        return type(e).__name__
    return ""


def answer(conf: dict, channel: str, sender: str, chat: str, text: str) -> str:
    """Ce qu'OpenClaw reçoit, et donc ce que le modèle pourra relire : jamais le détail."""
    refused = refused_caller(conf["approver"], channel, sender, chat)
    if refused:
        audit(conf, "refus : " + ", ".join(refused))
        return RESERVED
    words = text.replace("`", "").split()
    known = {name: names for names in conf["machines"] for name in names}
    if len(words) > 1 or (words and words[0] not in known):
        return "Usage : /intrusions (constats du parc) ou /intrusions <machine>.\nMachines : " + ", ".join(sorted(known))
    if words:
        names = known[words[0]]
        message = detail(names, read(conf, names[0]))
    else:
        message = summary(conf, read_all(conf))
    failed = deliver(conf, message)
    audit(conf, f"{words[0] if words else 'parc'} -> {failed or 'envoyé'}")
    if failed:
        return f"⚠️ Envoi impossible ({failed})."
    return "Détail envoyé dans un message à part, que le modèle ne voit pas."


def main() -> int:
    conf = json.loads(Path(sys.argv[1]).read_text())
    print(answer(conf, *sys.argv[2:6]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
