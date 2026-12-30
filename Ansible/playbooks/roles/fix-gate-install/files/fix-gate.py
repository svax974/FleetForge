#!/usr/bin/python3 -I
#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""Passerelle des correctifs validés : SEULE commande que le compte `openclaw-fix` exécute.

Déployé par `fix-gate-install` — NE PAS ÉDITER SUR L'HÔTE. Commande forcée de la clé, lancée en root par sudo : la
demande `<code> <action> [cible]` arrive dans SSH_ORIGINAL_COMMAND et n'est JAMAIS passée à un shell.

La liste est fermée et chaque action ne fait que RÉPARER : un service ou un conteneur en bonne santé, ou arrêté
proprement (donc sans doute exprès : bascule, restauration, mise en sécurité), est refusé, et les bases TimescaleDB (paire à bascule automatique) ne sont jamais touchées. Qui volerait la clé ne pourrait que
relancer ce qui est à terre et libérer de l'espace.
"""
import os
import re
import subprocess
import sys
import syslog

REQUEST_ID = re.compile(r"[0-9a-f]{8}")
UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,120}\.service")
CONTAINER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
PROTECTED = re.compile(r"timescale", re.I)
KEPT_JOURNAL = "1G"
# Le message d'erreur en dernier : lui seul peut contenir le séparateur.
STATE_FORMAT = ("{{.Name}}|{{.Config.Image}}|{{.State.Status}}|{{.HostConfig.RestartPolicy.Name}}|{{.State.ExitCode}}"
                "|{{.State.OOMKilled}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}|{{.State.Error}}")
STATE_KEYS = ("name", "image", "status", "policy", "exit", "oom", "health", "error")
# Sorties d'un `docker stop` (SIGTERM, puis SIGKILL) : un arrêt voulu, sauf manque de mémoire.
STOPPED_EXITS = ("0", "137", "143")
UNIT_FACTS = ("Type", "Result", "ActiveEnterTimestampMonotonic")


class Refused(Exception):
    pass


def run(*cmd: str, stdout_only: bool = False) -> tuple:
    """(code, sortie). Une commande absente ou trop longue est un échec, pas une exception. Ce qui DÉCIDE se lit sur
    la seule sortie standard : un avertissement sur l'autre ne doit pas passer pour une donnée."""
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=150, check=False)
    except FileNotFoundError:
        return 127, f"{cmd[0]} absent sur cette machine"
    except subprocess.TimeoutExpired:
        return 124, f"{cmd[0]} : délai dépassé"
    return res.returncode, (res.stdout if stdout_only else res.stdout + res.stderr).strip()


def ask(*cmd: str) -> str:
    return run(*cmd, stdout_only=True)[1]


def free_gib() -> str:
    fs = os.statvfs("/")
    return f"{fs.f_bavail * fs.f_frsize / 1024 ** 3:.1f} Gio libres sur /"


def unit_facts(unit: str) -> dict:
    """Ce qui distingue une panne d'un arrêt voulu. Illisible : refus, jamais un accord par défaut."""
    wanted = [word for name in UNIT_FACTS for word in ("-p", name)]
    code, out = run("systemctl", "show", *wanted, unit, stdout_only=True)
    facts = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    if code != 0 or not all(name in facts for name in UNIT_FACTS):
        raise Refused(f"état de {unit} illisible")
    return facts


def start_unit(unit: str) -> tuple:
    if not UNIT.fullmatch(unit) or PROTECTED.search(unit):
        raise Refused("unité non admise (un nom en .service, hors TimescaleDB)")
    enabled = ask("systemctl", "is-enabled", unit)
    if enabled != "enabled":
        raise Refused(f"{unit} n'est pas activée au démarrage ({enabled[:60]})")
    before = ask("systemctl", "is-active", unit)
    if before not in ("failed", "inactive"):
        raise Refused(f"{unit} n'est pas à terre ({before})")
    facts = unit_facts(unit)
    # Une tâche ponctuelle se rejouerait : migration, initialisation, sauvegarde.
    if facts["Type"] == "oneshot":
        raise Refused(f"{unit} est une tâche ponctuelle")
    # Ce que laisse `systemctl stop` : inactive, partie au moins une fois depuis le démarrage, sans erreur.
    ran = facts["ActiveEnterTimestampMonotonic"] != "0"
    if before == "inactive" and ran and facts["Result"] == "success":
        raise Refused(f"{unit} a été arrêtée proprement, sans doute exprès")
    # Tuée au délai d'arrêt : on voulait l'arrêter, elle a traîné.
    if ran and facts["Result"] == "timeout":
        raise Refused(f"{unit} a été tuée à l'arrêt, sans doute voulu")
    run("systemctl", "reset-failed", unit)
    code, out = run("systemctl", "start", unit)
    after = ask("systemctl", "is-active", unit)
    return code == 0 and after == "active", f"{unit} : {before} → {after}" + (f"\n{out[-300:]}" if code else "")


def container_state(name: str) -> dict:
    code, out = run("docker", "inspect", "--type", "container", "--format", STATE_FORMAT, name, stdout_only=True)
    if code != 0 or out.count("|") < len(STATE_KEYS) - 1:
        raise Refused("conteneur inconnu")
    state = dict(zip(STATE_KEYS, out.split("|", len(STATE_KEYS) - 1)))
    # Docker accepte aussi un identifiant ou son début : lui passerait à côté du nom protégé.
    if state["name"] != f"/{name}":
        raise Refused("le nom exact du conteneur est exigé")
    if PROTECTED.search(state["name"]) or PROTECTED.search(state["image"]):
        raise Refused("conteneur TimescaleDB : géré par la paire")
    return state


def broken(state: dict) -> bool:
    """En panne, et pas seulement arrêté : Docker relance lui-même un service qui tombe, un `exited` sans erreur a
    presque toujours été arrêté exprès."""
    if state["status"] in ("restarting", "dead"):
        return True
    if state["status"] == "running":
        return state["health"] == "unhealthy"
    crashed = state["oom"] == "true" or state["exit"] not in STOPPED_EXITS
    return state["status"] == "exited" and bool(state["error"] or (state["policy"] == "on-failure" and crashed))


def restart_container(name: str) -> tuple:
    if not CONTAINER.fullmatch(name) or PROTECTED.search(name):
        raise Refused("conteneur non admis (hors TimescaleDB)")
    state = container_state(name)
    # Sans relance automatique, c'est une tâche ponctuelle (migration, initialisation) : la relancer la rejouerait.
    if state["policy"] not in ("always", "unless-stopped", "on-failure"):
        raise Refused(f"{name} n'est pas un service (relance : {state['policy'] or 'aucune'})")
    if not broken(state):
        said = f"{state['status']}{', ' + state['health'] if state['health'] else ''}"
        raise Refused(f"{name} n'est pas en panne ({said}) : en bonne santé, ou arrêté proprement")
    code, out = run("docker", "restart", name)
    after = container_state(name)
    detail = f"\n{out[-300:]}" if code else ""
    moved = f"{name} : {state['status']} {state['health']} → {after['status']} {after['health']}"
    return code == 0 and after["status"] == "running", " ".join(moved.split()) + detail


def reclaim(*cmd: str) -> tuple:
    before = free_gib()
    code, out = run(*cmd)
    last = out.splitlines()[-1][:200] if out else ""
    return code == 0, f"{before} → {free_gib()}" + (f"\n{last}" if last else "")


# action → (nombre d'arguments, exécution)
ACTIONS = {
    "start-unit": (1, start_unit),
    "restart-container": (1, restart_container),
    "vacuum-journal": (0, lambda: reclaim("journalctl", f"--vacuum-size={KEPT_JOURNAL}")),
    "apt-clean": (0, lambda: reclaim("apt-get", "clean")),
    "prune-images": (0, lambda: reclaim("docker", "image", "prune", "--force")),
    "prune-build-cache": (0, lambda: reclaim("docker", "builder", "prune", "--force")),
}


def main() -> int:
    words = os.environ.get("SSH_ORIGINAL_COMMAND", "").split()
    known = len(words) >= 2 and REQUEST_ID.fullmatch(words[0]) and words[1] in ACTIONS
    if not known or len(words) - 2 != ACTIONS[words[1]][0]:
        print("Usage : <code> " + " | ".join(ACTIONS))
        return 2
    try:
        ok, report = ACTIONS[words[1]][1](*words[2:])
        code = 0 if ok else 1
    except Refused as e:
        report, code = f"refusé : {e}", 3
    target = words[2] if len(words) > 2 else "-"
    syslog.openlog("openclaw-fix")
    syslog.syslog(syslog.LOG_NOTICE, f"id={words[0]} action={words[1]} target={target[:130]!r} result={code}")
    print(report)
    return code


if __name__ == "__main__":
    sys.exit(main())
