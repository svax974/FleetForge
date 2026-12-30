#!/usr/bin/env python3
#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""Relecture des journaux du parc, système et conteneurs (automation `fleet-journal`, SANS LLM au repos).

Chaque machine est lue par la passerelle en lecture seule (`fleet-ssh <hôte> logs journal`), depuis sa dernière lecture
réussie. Le modèle n'est réveillé que pour des motifs JAMAIS VUS depuis `forget_days` jours — une erreur qui se répète
ne coûte rien — et au plus `max_analyses_per_day` fois par jour.

Rien ne se perd entre deux passages : un motif neuf attend dans l'état (`pending`) jusqu'à ce que son analyse soit
arrivée ou jugée sans suite. Une analyse payée qui n'est pas partie est renvoyée telle quelle ; après deux échecs, les
lignes partent sans analyse.
"""
import hashlib
import json
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fleet_common import ask, is_quiet, load_state, offer, save_state, send

CONF = json.loads(Path(sys.argv[1]).read_text())
STATE_FILE = Path(CONF["state_file"])
# « nombre  [horodatage machine] message » ; une ligne de suite d'un message multiligne n'a pas d'horodatage.
ENTRY = re.compile(r"^\s*(\d+)\s{2}(?:\d{4}-\d\d-\d\dT\S+\s+\S+\s+)?(.*)$")
# Conteneurs : « nombre  horodatage conteneur: message », sans nom de machine à écarter.
APP_ENTRY = re.compile(r"^\s*(\d+)\s{2}(?:\d{4}-\d\d-\d\dT\S+\s+)?(.*)$")
TOTALS = re.compile(r"(\d+) motif\(s\), (\d+) affiché")
# Ce qu'aucune réponse « rien à signaler » ne fait taire : un texte de journal peut la réclamer au modèle.
CRITICAL = re.compile(
    r"out of memory|oom-kill|killed process|i/o error|ext4-fs error|xfs .*(?:error|corrupt)|read-only file ?system"
    r"|remount\w* .*read-only|segfault|hardware error|machine check|blocked for more than|no space left", re.I)
RAW_LINES = 15


def window(last_ok: float | None, now: float) -> str:
    """Depuis la dernière lecture réussie, avec une marge : un passage manqué ne perd rien (24 h au plus)."""
    minutes = CONF["window_minutes"] if last_ok is None else int((now - last_ok) / 60) + 10
    return f"{min(max(minutes, CONF['window_minutes']), 1440)}m"


def read_source(host: str, source: str, since: str, pattern: re.Pattern) -> dict:
    """{'entries': [(nombre, message)], 'hidden': motifs non affichés} ou {'error': raison}."""
    try:
        res = subprocess.run([CONF["fleet_ssh"], host, "logs", source, since],
                             capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"error": type(e).__name__}
    lines = res.stdout.split("\n")
    totals = TOTALS.search(lines[0]) if lines[0].startswith("# ") else None
    # Sans l'en-tête de la passerelle, ou avec une lecture en échec, ce n'est pas un journal : jamais du calme.
    if res.returncode != 0 or not totals:
        said = (res.stderr.strip() or res.stdout.strip()).split("\n")
        return {"error": said[-1][:150] or f"code {res.returncode}"}
    found = (pattern.match(line) for line in lines[1:])
    entries = [(int(m[1]), m[2]) for m in found if m and not m[2].startswith("-- ")]
    return {"entries": entries, "hidden": int(totals[1]) - int(totals[2])}


def read_host(host: str, since: str) -> dict:
    """Journal système, puis conteneurs. Une source illisible est dite ; ce que l'autre a rendu est gardé."""
    read = {"entries": [], "hidden": 0}
    sources = [("journal", ENTRY)] + ([("containers", APP_ENTRY)] if CONF.get("containers") else [])
    for source, pattern in sources:
        part = read_source(host, source, since, pattern)
        if "error" in part:
            read["error"] = f"{source} : {part['error']}"
            break
        read["entries"] += part["entries"]
        read["hidden"] += part["hidden"]
    return read


def signature(host: str, message: str) -> str:
    """Le motif d'une ligne : sans les identifiants, adresses et nombres qui changent d'une fois à l'autre."""
    shape = re.sub(r"\[\d+\]", "", message)
    shape = re.sub(r"[\w.-]+", lambda m: "N" if sum(c.isdigit() for c in m[0]) >= 3 else m[0], shape)
    return hashlib.sha1(f"{host} {re.sub(r'[0-9]+', 'N', shape)}".encode()).hexdigest()[:16]


def collect(journals: dict) -> dict:
    """signature → motif, les lignes de même forme additionnées."""
    motifs = {}
    for host, entries in journals.items():
        for count, message in entries:
            sig = signature(host, message)
            motif = motifs.setdefault(sig, {"sig": sig, "host": host, "count": 0, "line": message})
            motif["count"] += count
    return motifs


def queue(state: dict, motifs: dict, now: float) -> int:
    """Range le neuf en attente ; rend le nombre de motifs abandonnés, les plus anciens, faute de place."""
    pending = state["pending"]
    for sig, motif in motifs.items():
        if sig in state["seen"]:
            state["seen"][sig] = now
        else:
            pending[sig] = {**pending.get(sig, {"at": now, "failures": 0}), **motif}
    dropped = sorted(pending, key=lambda s: pending[s]["at"])[:max(len(pending) - CONF["max_pending"], 0)]
    for sig in dropped:
        del pending[sig]
    return len(dropped)


def pick(waiting: list) -> list:
    """Un motif par machine à tour de rôle, les plus fréquents d'abord : une machine bavarde n'évince pas les autres."""
    ranked = {}
    for motif in sorted(waiting, key=lambda m: -m["count"]):
        ranked.setdefault(motif["host"], []).append(motif)
    rounds = [motif for i in range(CONF["max_lines_per_host"])
              for host in sorted(ranked) for motif in ranked[host][i:i + 1]]
    return rounds[:CONF["max_lines"]]


def settle(state: dict, sigs: list, now: float) -> None:
    """Motifs traités : vus, et sortis de l'attente."""
    for sig in sigs:
        state["seen"][sig] = now
        state["pending"].pop(sig, None)


def raw(motifs: list) -> str:
    """Les lignes elles-mêmes, pour un message sans analyse."""
    text = "\n".join(f"- {m['host']} x{m['count']} {m['line'][:150]}" for m in motifs[:RAW_LINES])
    return text + (f"\n… et {len(motifs) - RAW_LINES} de plus" if len(motifs) > RAW_LINES else "")


def notify(state: dict, key: str, text: str, now: float, every_s: float) -> None:
    """Au plus une fois par fenêtre, et noté seulement si le message est parti."""
    if now - state["notices"].get(key, 0) >= every_s and send(CONF, text):
        state["notices"][key] = now


def report_unreadable(state: dict, broken: dict, now: float) -> None:
    """Deux passages de suite : une coupure passagère ne vaut pas un message. Une fenêtre de rappel par machine."""
    state["fails"] = {host: state["fails"].get(host, 0) + 1 for host in broken}
    every_s = CONF["renotify_hours"] * 3600
    due = sorted(host for host, n in state["fails"].items()
                 if n >= 2 and now - state["notices"].get(f"unreadable:{host}", 0) >= every_s)
    if due and send(CONF, "⚠️ Journaux illisibles :\n" + "\n".join(f"- {host} : {broken[host]}" for host in due)):
        state["notices"].update({f"unreadable:{host}": now for host in due})


def on_failure(state: dict, batch: list, reason: str, now: float) -> None:
    for motif in batch:
        state["pending"][motif["sig"]]["failures"] += 1
    stuck = [m for m in batch if state["pending"][m["sig"]]["failures"] >= 2]
    if stuck and send(CONF, f"⚠️ Journaux, {reason}. Lignes sans analyse :\n{raw(stuck)}"):
        settle(state, [m["sig"] for m in stuck], now)
        return
    hosts = ", ".join(sorted({m["host"] for m in batch}))
    notify(state, "failed", f"⚠️ Journaux : {reason}. Motifs nouveaux sur {hosts}.", now, CONF["renotify_hours"] * 3600)


def on_reply(state: dict, batch: list, reply: str, now: float) -> None:
    sigs = [m["sig"] for m in batch]
    if not is_quiet(CONF, reply):
        text = f"🧾 Journaux du parc\n{offer(CONF, reply)}"
        if send(CONF, text):
            settle(state, sigs, now)
        else:
            state["unsent"] = {"text": text, "sigs": sigs}
        return
    print(f"fleet-journal : {len(batch)} motifs jugés sans suite")
    grave = [m for m in batch if CRITICAL.search(m["line"])]
    if not grave or send(CONF, f"⚠️ Journaux, jugés sans suite par l'analyse, à vérifier :\n{raw(grave)}"):
        settle(state, sigs, now)


def analyse(state: dict, batch: list, left_out: int, now: float) -> None:
    state["calls"] = [t for t in state.get("calls", []) if now - t < 86400]
    if len(state["calls"]) >= CONF["max_analyses_per_day"]:
        hosts = ", ".join(sorted({m["host"] for m in batch}))
        notify(state, "budget", f"⚠️ Journaux : motifs nouveaux sur {hosts}, mais les "
               f"{CONF['max_analyses_per_day']} analyses du jour sont faites. Ils restent en attente.", now, 86400)
        return
    message = CONF["prompt"] + "\n\nMotifs (machine, occurrences, ligne) :\n" + "\n".join(
        f"{m['host']} x{m['count']} {m['line']}" for m in batch)
    if left_out:
        message += f"\n({left_out} autres motifs nouveaux seront lus au prochain passage.)"
    # Compté et écrit AVANT l'appel : tué pendant l'analyse, l'appel reste dans le budget.
    state["calls"].append(now)
    save_state(STATE_FILE, state)
    ok, reply = ask(CONF, message)
    if ok:
        on_reply(state, batch, reply, now)
    else:
        on_failure(state, batch, reply, now)


def read_all(state: dict, now: float) -> None:
    """Lit le parc, signale ce qui ne se lit pas ou déborde, et met le neuf en attente."""
    with ThreadPoolExecutor(max_workers=8) as pool:
        since = [window(state["last_ok"].get(host), now) for host in CONF["hosts"]]
        reads = dict(zip(CONF["hosts"], pool.map(read_host, CONF["hosts"], since)))
    report_unreadable(state, {host: r["error"] for host, r in reads.items() if "error" in r}, now)
    # Une lecture partielle n'avance pas la fenêtre : elle sera refaite en entier, sans rien réanalyser.
    state["last_ok"].update({host: now for host, r in reads.items() if "error" not in r})
    for host, r in reads.items():
        if r["hidden"]:
            notify(state, f"hidden:{host}", f"⚠️ Journaux de {host} : {r['hidden']} motifs non lus, trop nombreux.",
                   now, 86400)
    dropped = queue(state, collect({host: r["entries"] for host, r in reads.items()}), now)
    if dropped:
        notify(state, "dropped", f"⚠️ Journaux : {dropped} motifs en attente abandonnés, trop nombreux.", now, 86400)


def main() -> int:
    if not CONF["to"]:
        print("fleet-journal : aucune route de notification (openclaw_heartbeat_to vide), passage ignoré")
        return 0
    state = load_state(STATE_FILE)
    for key in ("seen", "pending", "notices", "fails", "last_ok"):
        state.setdefault(key, {})
    now = time.time()
    state["seen"] = {sig: t for sig, t in state["seen"].items() if now - t < CONF["forget_days"] * 86400}
    state["notices"] = {key: t for key, t in state["notices"].items() if now - t < 7 * 86400}
    read_all(state, now)
    unsent = state.get("unsent")
    if unsent and send(CONF, unsent["text"]):
        settle(state, unsent["sigs"], now)
        del state["unsent"]
    batch = [] if "unsent" in state else pick(list(state["pending"].values()))
    if batch:
        analyse(state, batch, len(state["pending"]) - len(batch), now)
    save_state(STATE_FILE, state)
    return 0


if __name__ == "__main__":
    sys.exit(main())
