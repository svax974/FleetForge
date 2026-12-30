#!/usr/bin/env python3
#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""Applique un correctif proposé, sur ordre de l'administrateur (commande Telegram `/fix`, extension `fleet-fix`).

    fleet-fix.py CONFIG CANAL EXPÉDITEUR CONVERSATION "texte après /fix"

Le modèle n'intervient pas : l'extension passe le canal, l'expéditeur et la conversation tels que la passerelle les a
reçus, et seul l'administrateur configuré, en conversation privée, est servi.

En deux temps : `/fix <code>` n'exécute RIEN, il redit ce que le code fera, d'après la proposition enregistrée ;
`/fix <code> <confirmation>` l'exécute. L'agent de discussion écrit dans la même conversation : un bouton ou un libellé
trompeur de sa part ne peut pas faire exécuter autre chose que ce qui vient d'être affiché. Chaque proposition ne
s'exécute qu'une fois, dans les 24 h.
"""
import json
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path

from fleet_common import PROPOSAL_TTL_S, admitted, describe, locked

CODE = re.compile(r"[0-9a-f]{8}")
CONFIRM_TTL_S = 300


def audit(conf: dict, line: str) -> None:
    with open(conf["log_file"], "a", encoding="utf-8") as handle:
        handle.write(f"{time.strftime('%F %T')} {line}\n")


def pending(conf: dict, now: float) -> str:
    with locked(Path(conf["store"])) as store:
        rows = [f"`/fix {code}` — {describe(p)}" for code, p in sorted(store.items(), key=lambda e: e[1]["at"])
                if p["status"] == "pending" and now - p["at"] < PROPOSAL_TTL_S]
    return "Correctifs en attente :\n" + "\n".join(rows) if rows else "Aucun correctif en attente."


def refusal(conf: dict, proposal: dict | None, now: float) -> str:
    """Pourquoi cette proposition ne peut pas s'exécuter ; vide si elle le peut."""
    if not proposal:
        return "Code inconnu. /fix donne la liste."
    if proposal["status"] != "pending":
        return f"Déjà traité ({proposal['status']}) : {describe(proposal)}"
    if now - proposal["at"] >= PROPOSAL_TTL_S:
        return "Code périmé. L'analyse suivante le reproposera si le problème dure."
    if not admitted(conf["hosts"], proposal["host"], proposal["action"], proposal["target"]):
        return "Correctif hors catalogue, refusé."
    return ""


def preview(conf: dict, code: str, now: float) -> str:
    with locked(Path(conf["store"])) as store:
        proposal = store.get(code)
        said = refusal(conf, proposal, now)
        if said:
            return said
        proposal["confirm"], proposal["confirm_at"] = secrets.token_hex(3), now
        return (f"À confirmer — {describe(proposal)}\nPour l'appliquer, dans les 5 minutes :\n"
                f"`/fix {code} {proposal['confirm']}`")


def claim(conf: dict, code: str, confirm: str, now: float):
    """La proposition, marquée prise AVANT son exécution : deux envois de la confirmation n'en lancent qu'une."""
    with locked(Path(conf["store"])) as store:
        proposal = store.get(code)
        said = refusal(conf, proposal, now)
        if said:
            return said
        if confirm != proposal.get("confirm") or now - proposal.get("confirm_at", 0) >= CONFIRM_TTL_S:
            return f"Confirmation invalide ou périmée. Renvoyez `/fix {code}`."
        proposal["status"] = "lancé"
        return dict(proposal)


def apply(conf: dict, code: str, proposal: dict) -> str:
    request = f"{code} {proposal['action']} {proposal['target']}".strip()
    try:
        res = subprocess.run([conf.get("ssh", "/usr/bin/ssh"), "-F", conf["ssh_config"], "--", proposal["host"], request],
                             capture_output=True, text=True, timeout=200, check=False)
        status = {0: "appliqué", 1: "en échec", 3: "refusé"}.get(res.returncode, "injoignable")
        said = (res.stdout.strip() or res.stderr.strip())[-1500:]
    except (OSError, subprocess.TimeoutExpired) as e:
        status, said = "sans réponse", type(e).__name__
    with locked(Path(conf["store"])) as store:
        if code in store:
            store[code]["status"] = status
    audit(conf, f"{code} {proposal['host']} {request.partition(' ')[2]} -> {status}")
    mark = "✅" if status == "appliqué" else "⚠️"
    return f"{mark} {describe(proposal)} — {status}\n{said}".strip()


def answer(conf: dict, channel: str, sender: str, chat: str, text: str) -> str:
    admin = conf["approver"]
    seen = {"canal": channel == "telegram", "expéditeur": bool(admin) and sender.removeprefix("telegram:") == admin,
            # `telegram:<id>` est la conversation privée ; un groupe s'écrit `telegram:group:<id>`.
            "conversation privée": chat == f"telegram:{admin}"}
    if not all(seen.values()):
        audit(conf, "refus : " + ", ".join(name for name, ok in seen.items() if not ok))
        return "Réservé à l'administrateur du parc, en conversation privée."
    words = text.replace("`", "").split()
    now = time.time()
    if not words or words == ["list"]:
        return pending(conf, now)
    if len(words) > 2 or not CODE.fullmatch(words[0]):
        return "Usage : /fix (liste), /fix <code>, puis la commande de confirmation affichée."
    if len(words) == 1:
        return preview(conf, words[0], now)
    proposal = claim(conf, words[0], words[1], now)
    return proposal if isinstance(proposal, str) else apply(conf, words[0], proposal)


def main() -> int:
    conf = json.loads(Path(sys.argv[1]).read_text())
    print(answer(conf, *sys.argv[2:6]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
