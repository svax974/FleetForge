#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""Ce que les veilles (`fleet-watch.py`, `fleet-journal.py`) et les commandes partagent : état, envoi, appel de l'agent.

Posé à côté d'elles : Python cherche les modules dans le dossier du script lancé.
"""
import contextlib
import fcntl
import json
import re
import secrets
import subprocess
import time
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


RESERVED = "Réservé à l'administrateur du parc, en conversation privée."


def refused_caller(admin: str, channel: str, sender: str, chat: str) -> list:
    """Ce qui ne va pas chez l'appelant d'une commande d'administrateur (`/fix`, `/intrusions`) ; vide s'il est admis."""
    seen = {"canal": channel == "telegram", "expéditeur": bool(admin) and sender.removeprefix("telegram:") == admin,
            # `telegram:<id>` est la conversation privée ; un groupe s'écrit `telegram:group:<id>`.
            "conversation privée": chat == f"telegram:{admin}"}
    return [name for name, ok in seen.items() if not ok]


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


# === Correctifs proposés =====================================================
#
# Le modèle ne fait que PROPOSER, par une ligne « CORRECTIF <machine> <action> [cible] » ; rien ne s'exécute sans la
# commande `/fix <code>` de l'administrateur (voir fleet-fix.py). Les codes et les libellés que lit l'administrateur
# viennent d'ici, jamais du texte du modèle.

# action → (forme de la cible, libellé). Le catalogue de `fix-gate`, qui revérifie tout sur la machine.
FIXES = {
    "start-unit": (r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,120}\.service", "démarrer le service {}"),
    "restart-container": (r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", "redémarrer le conteneur {}"),
    "vacuum-journal": (None, "réduire le journal système à 1 Go"),
    "apt-clean": (None, "vider le cache des paquets"),
    "prune-images": (None, "supprimer les images Docker sans nom"),
    "prune-build-cache": (None, "vider le cache de construction Docker"),
}
PROPOSAL = re.compile(r"^\W*CORRECTIF\s+([\w.-]+)\s+([a-z-]+)(?:\s+([\w.@:-]+))?\W*$")
MAX_PROPOSALS = 3
PROPOSAL_TTL_S = 86400


@contextlib.contextmanager
def locked(path: Path):
    """L'état lu, modifié puis réécrit sans qu'un autre processus s'intercale."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path.with_name(path.name + ".lock"), "w", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = load_state(path)
        yield state
        save_state(path, state)


def describe(proposal: dict) -> str:
    return f"{proposal['host']} : {FIXES[proposal['action']][1].format(proposal['target'])}"


def admitted(hosts: list, host: str, action: str, target: str) -> bool:
    if host not in hosts or action not in FIXES:
        return False
    shape = FIXES[action][0]
    return not target if shape is None else bool(re.fullmatch(shape, target))


def register(path: Path, wanted: list, now: float) -> list:
    """(code, proposition) pour chaque correctif, le code déjà en attente étant repris plutôt que doublé."""
    out = []
    with locked(path) as store:
        for code in [c for c, p in store.items() if now - p["at"] > 7 * PROPOSAL_TTL_S]:
            del store[code]
        for host, action, target in wanted:
            same = [c for c, p in store.items() if (p["host"], p["action"], p["target"]) == (host, action, target)
                    and p["status"] == "pending" and now - p["at"] < PROPOSAL_TTL_S]
            code = same[0] if same else secrets.token_hex(4)
            store[code] = {"host": host, "action": action, "target": target, "at": now, "status": "pending"}
            out.append((code, store[code]))
    return out


def offer(conf: dict, reply: str) -> str:
    """La réponse du modèle sans ses lignes de correctif, suivie des commandes de ceux que le catalogue admet."""
    kept, wanted = [], []
    for line in reply.splitlines():
        found = PROPOSAL.match(line.replace("`", ""))
        if found:
            wanted.append((found[1], found[2], found[3] or ""))
        # Ni ligne de correctif, ni « /fix » écrit par le modèle : un code ne vient que d'ici.
        elif "/fix" not in line.lower():
            kept.append(line)
    text = "\n".join(kept).strip()
    fix = conf.get("fix")
    if not fix:
        return text
    wanted = [w for w in dict.fromkeys(wanted) if admitted(fix["hosts"], *w)][:MAX_PROPOSALS]
    if not wanted:
        return text
    offers = register(Path(fix["store"]), wanted, time.time())
    return f"{text}\n\n🔧 Correctifs, à appliquer sur votre ordre (24 h) :\n" + "\n".join(
        f"`/fix {code}` — {describe(p)}" for code, p in offers)
