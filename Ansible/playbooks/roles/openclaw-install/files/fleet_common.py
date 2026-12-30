#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""Ce que les veilles (`fleet-watch.py`, `fleet-journal.py`) partagent : état, envoi, appel de l'agent.

Posé à côté d'elles : Python cherche les modules dans le dossier du script lancé.
"""
import json
import subprocess
import uuid
from pathlib import Path


def load_state(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Remplacé d'un coup : un processus tué ne laisse pas un état illisible, qui remettrait les budgets à zéro.
    partial = path.with_name(path.name + ".tmp")
    partial.write_text(json.dumps(state))
    partial.replace(path)


def send(conf: dict, text: str) -> bool:
    """Message direct, sans modèle. Rend False s'il n'est pas parti."""
    account = ["--account", conf["account"]] if conf["account"] else []
    try:
        res = subprocess.run(
            [conf["binary"], "message", "send", "--channel", conf["channel"],
             *account, "--target", conf["to"], "-m", text],
            check=False, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return res.returncode == 0


def is_quiet(conf: dict, reply: str) -> bool:
    """La réponse convenue pour « rien à signaler »."""
    return reply.strip(" .«»\"").upper() == conf["quiet_reply"].upper()


def ask(conf: dict, message: str) -> tuple[bool, str]:
    """Une analyse par l'agent : (réussie, réponse ou raison de l'échec)."""
    msg_file = Path(conf["state_file"]).with_suffix(".msg")
    msg_file.write_text(message)
    # Pas de `--deliver` : en échec, l'agent envoyait lui-même son message
    # d'erreur (« Request timed out… »), puis ce script le sien — deux messages
    # pour un incident. La réponse est lue sur stdout et envoyée ici, une fois.
    cmd = [conf["binary"], "agent", "--agent", conf["agent"], "--message-file", str(msg_file),
           "--session-id", str(uuid.uuid4()), "--thinking", conf["thinking"],
           "--channel", conf["channel"], "--timeout", str(conf["timeout"])]
    if conf["model"]:
        cmd += ["--model", conf["model"]]
    # Un délai dépassé n'est pas un modèle indisponible : le 21/10/2026, le
    # modèle répondait en 200 depuis 5 min, l'agent tournait en rond.
    late = f"analyse interrompue au bout de {conf['timeout']} s"
    try:
        res = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=conf["timeout"] + 60)
    except subprocess.TimeoutExpired:
        return False, late
    reply = res.stdout.strip()
    if res.returncode == 0 and reply:
        return True, reply
    # La cause est souvent sur stderr (réflexion refusée, crédit épuisé) : « réponse vide » ne dit rien.
    cause = reply or " ".join((res.stderr.strip().splitlines() or [""])[-1].split())[:200]
    return False, late if "timed out" in cause else f"analyse impossible ({cause or 'réponse vide'})"
