#!/usr/bin/env python3
"""Veille du parc pilotée par OpenClaw (automation `fleet-watch`, SANS LLM au repos).

Interroge Alertmanager, retire les hôtes volontairement non surveillés, puis
ne réveille le modèle que si l'ensemble des alertes a CHANGÉ (ou s'il persiste
depuis plus de `renotify_hours`). Un ensemble qui disparaît puis revient dans
cette fenêtre n'est pas un changement. Rien d'ouvert = aucun token consommé.

Trois sources (`source` de la configuration) :
- `alertmanager` : l'Alertmanager du parc, en direct ; hôtes et `monitor: off`
  figés dans la configuration au déploiement ;
- `gate` : le même, lu par la passerelle en lecture seule de sa machine
  (`fleet-ssh <hôte> alerts`), sans ouvrir son port, dont l'API permet aussi
  de créer des silences ;
- `fleetforge` : la FleetForge du parc (API d'automatisation, compte en
  lecture) — alertes par `alertmanager_alerts`, hôtes et `monitored` par
  `list_hosts`, relus à chaque passage. Identifiants dans l'environnement de
  la gateway (`auth_env`, posé par `.openclaw.env`), jamais dans ce fichier.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import fleet_common as common
from fleet_common import ask, is_quiet, offer

CONF = json.loads(Path(sys.argv[1]).read_text())
STATE_FILE = Path(CONF["state_file"])


def send(message: str) -> bool:
    return common.send(CONF, message)


def source() -> str:
    """Ce qui est interrogé, pour les messages d'échec."""
    if CONF.get("source") == "fleetforge":
        return f"FleetForge ({CONF['fleetforge']['url']})"
    if CONF.get("source") == "gate":
        return f"Alertmanager (lu sur {CONF['gate']['host']} par fleet-ssh)"
    return f"Alertmanager ({CONF['alertmanager']})"


def fleetforge(command: str, body: dict):
    """Commande de l'API d'automatisation de la FleetForge du parc. Un refus
    remonte avec son code (`forbidden`, `unknown_parc`…), pas seulement le
    statut HTTP : c'est lui qui dit quoi corriger."""
    ff = CONF["fleetforge"]
    auth = os.environ.get(ff["auth_env"], "")
    if not auth:
        raise RuntimeError(f"{ff['auth_env']} absent de l'environnement de la gateway (.openclaw.env)")
    request = urllib.request.Request(
        f"{ff['url']}/api/{command}", data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Basic {auth}"})
    try:
        with urllib.request.urlopen(request, timeout=ff["timeout"]) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        try:
            detail = json.load(e)
            reason = f"{detail.get('code')} : {detail.get('error')}"
        except ValueError:
            reason = e.reason
        raise RuntimeError(f"{command} → HTTP {e.code} {reason}") from None


def fetch_gate_alerts() -> list:
    """Alertes lues par la passerelle. Une réponse sans son en-tête, ou coupée, est un échec, jamais « rien d'ouvert »."""
    gate = CONF["gate"]
    res = subprocess.run([gate["command"], gate["host"], "alerts", str(gate["port"])],
                         capture_output=True, text=True, timeout=gate["timeout"], check=False)
    lines = res.stdout.splitlines()
    head = re.fullmatch(r"alerts total=(\d+) shown=(\d+)", lines[0]) if lines else None
    if res.returncode != 0 or not head or len(lines) != 1 + int(head[2]):
        said = (res.stderr if res.returncode else res.stdout).strip() or res.stdout.strip()
        raise RuntimeError(f"code {res.returncode} : {said.splitlines()[-1][:200] if said else 'réponse vide'}")
    alerts = [json.loads(line) for line in lines[1:]]
    CONF["left_out"] = int(head[1]) - len(alerts)
    return alerts


def fetch_alerts() -> list:
    if CONF.get("source") == "gate":
        return fetch_gate_alerts()
    if CONF.get("source") == "fleetforge":
        parc = CONF["fleetforge"]["parc"]
        hosts = fleetforge("list_hosts", {"parc": parc})
        # Mêmes champs que la configuration de la source `alertmanager`.
        CONF["hosts"] = {h["name"]: {"ip": h["ip"], "roles": h["roles"]}
                         for h in hosts if h.get("monitored", True)}
        CONF["ignore"] = CONF["ignore"] + [h["name"] for h in hosts if not h.get("monitored", True)]
        return fleetforge("alertmanager_alerts", {"parc": parc})
    url = f"{CONF['alertmanager']}/api/v2/alerts?active=true&silenced=false&inhibited=false"
    with urllib.request.urlopen(url, timeout=15) as r:
        return json.load(r)


def resolve_machine(instance: str) -> str | None:
    """Nom d'inventaire à passer à fleet-ssh (`ssh_diagnose` avec la source
    `fleetforge`). Une `instance` n'en est pas
    toujours un : llamacpp numérote ses instances (`lamacpp-1` pour l'entrée
    `lamacpp`), et l'agent tournait alors en rond sur « instance inconnue »
    (constat du 21/10/2026, analyse de 07:56)."""
    if instance in CONF["hosts"]:
        return instance
    prefixes = [h for h in CONF["hosts"] if instance.startswith(h + "-")]
    return max(prefixes, key=len) if prefixes else None


def check_prometheus(state: dict, alive: bool, now: float) -> None:
    """Sans la `Watchdog` toujours active, Prometheus ne dit plus rien : une liste vide n'est pas du calme. Deux
    passages de suite : un Alertmanager qui redémarre ne l'a pas encore reçue."""
    if alive:
        state.pop("blind_passes", None)
        state.pop("blind_told", None)
        return
    state["blind_passes"] = state.get("blind_passes", 0) + 1
    if (state["blind_passes"] >= 2 and now - state.get("blind_told", 0) >= CONF["renotify_hours"] * 3600
            and send("⚠️ Prometheus ne transmet plus rien à Alertmanager : le parc n'est plus surveillé.")):
        state["blind_told"] = now


def tell_intrusions(state: dict, found: list, now: float) -> None:
    """Les alertes d'intrusion partent sans modèle : il ne peut pas en lire le détail, et un « rien à signaler » de sa
    part les tairait. Chaque alerte est redite après `renotify_hours` ; un nouveau constat change sa date de début,
    sauf pour un port (règle sans compte de constats) : il attend ce renvoi."""
    every = CONF["renotify_hours"] * 3600
    told = {k: at for k, at in state.get("intrusions_told", {}).items() if now - at < every}
    due = {}
    for a in found:
        lb = a["labels"]
        key = "|".join((lb.get("alertname", ""), lb.get("instance", ""), a.get("startsAt") or ""))
        if key not in told:
            due[key] = a.get("annotations", {}).get("summary") or f"{lb.get('alertname')} sur {lb.get('instance')}"
    if due and send("\n".join(["🚨 Veille d'intrusion :", *(f"- {s}" for s in due.values()), "Détail : /intrusions"])):
        told.update(dict.fromkeys(due, now))
    state["intrusions_told"] = told


def main() -> int:
    if not CONF["to"]:
        # Automation installée avant la route Telegram : rien à interroger ni à
        # analyser, et l'état n'est pas touché — au premier passage avec une
        # route, les alertes ouvertes sont notifiées comme nouvelles.
        print("fleet-watch : aucune route de notification (openclaw_heartbeat_to vide), passage ignoré")
        return 0
    state = common.load_state(STATE_FILE)
    now = time.time()
    try:
        alerts = fetch_alerts()
    except Exception as e:  # noqa: BLE001 — toute panne de la source est le signal
        # Redit à chaque fenêtre de renvoi tant que ça dure, et noté seulement si le message est parti.
        if (now - state.get("am_down", 0) >= CONF["renotify_hours"] * 3600
                and send(f"⚠️ {source()} injoignable : {e}")):
            state["am_down"] = now
        common.save_state(STATE_FILE, state)
        return 0

    state.pop("am_down", None)
    heartbeat = [a for a in alerts if a["labels"].get("alertname") == "Watchdog"]
    alerts = [a for a in alerts if a not in heartbeat]
    if CONF.get("expect_watchdog"):
        # Une liste coupée par la passerelle a pu la laisser de côté : la moins grave sort en dernier.
        check_prometheus(state, bool(heartbeat) or CONF.get("left_out", 0) > 0, now)
    ignored = set(CONF["ignore"])
    open_alerts = [
        a for a in alerts
        if not ({a["labels"].get("instance"), a["labels"].get("node")} & ignored)
    ]
    if CONF.get("intrusions_command"):
        found = [a for a in open_alerts if a["labels"].get("alertname", "").startswith("Intrusion")]
        open_alerts = [a for a in open_alerts if a not in found]
        tell_intrusions(state, found, now)
        common.save_state(STATE_FILE, state)
    # Alertes que la source n'a pas détaillées : jamais prises pour du calme.
    left_out = CONF.get("left_out", 0)
    more = f"⚠️ {left_out} alertes de plus, non détaillées." if left_out else ""
    if not open_alerts and not left_out:
        # L'empreinte est CONSERVÉE : une alerte qui s'éteint puis se rallume
        # dans la fenêtre de renvoi n'est pas un nouvel ensemble. L'effacer ici
        # relançait une analyse complète à chaque oscillation autour du seuil
        # (constat du 20/10/2026 : SearxngEnginesUnresponsive, deux analyses à
        # 2 h d'écart, la seconde en timeout).
        common.save_state(STATE_FILE, state)
        return 0

    # `service` fait partie de l'identité : svcprobe expose tous les services
    # d'une machine sous un même `instance`, deux services tombés à la suite y
    # étaient donc indiscernables.
    key = lambda a: (a["labels"].get("alertname", ""), a["labels"].get("instance", ""),
                     a["labels"].get("service", ""))
    open_alerts.sort(key=key)
    fingerprint = hashlib.sha1(json.dumps([[key(a) for a in open_alerts], left_out]).encode()).hexdigest()
    if (state.get("fingerprint") == fingerprint
            and now - state.get("notified_at", 0) < CONF["renotify_hours"] * 3600):
        common.save_state(STATE_FILE, state)
        return 0

    lines = []
    for a in open_alerts:
        lb, an = a["labels"], a.get("annotations", {})
        machine = resolve_machine(lb.get("instance", ""))
        lines.append(json.dumps({
            "alertname": lb.get("alertname"), "instance": lb.get("instance"),
            "service": lb.get("service"), "job": lb.get("job"), "severity": lb.get("severity"),
            "depuis": a.get("startsAt"), "resume": an.get("summary") or an.get("description"),
            "machine": machine, "hote": CONF["hosts"].get(machine, {}),
        }, ensure_ascii=False))
    message = CONF["prompt"] + "\n\nAlertes ouvertes (hors hôtes non surveillés) :\n" + "\n".join(lines)

    ok, reply = ask(CONF, message)
    if not ok:
        sent = send(f"⚠️ Alertes ouvertes, {reply} :\n" + "\n".join(
            [f"- {a['labels'].get('alertname')} : {a['labels'].get('service') or a['labels'].get('job')}"
             f" sur {a['labels'].get('instance')}" for a in open_alerts] + ([more] if more else [])))
    elif is_quiet(CONF, reply) and not left_out:
        # Tout est rétabli, rien n'est envoyé. L'empreinte n'est pas marquée
        # notifiée au premier « rien à signaler » : une alerte encore dans sa
        # rétention (`keep_firing_for`) qui retombe garde la même empreinte, et
        # serait sinon tue pendant `renotify_hours`. Le tick suivant réanalyse
        # donc une fois ; un second « rien à signaler » vaut notification.
        if state.get("quiet") != fingerprint:
            common.save_state(STATE_FILE, {**state, "quiet": fingerprint})
            return 0
        sent = True
    else:
        sent = send(f"{offer(CONF, reply)}\n{more}".strip())
    # Message non parti : retenté dans une heure, pas à chaque passage (chaque reprise relance une analyse payante).
    notified_at = now if sent else now - CONF["renotify_hours"] * 3600 + 3600
    state.pop("quiet", None)
    common.save_state(STATE_FILE, {**state, "fingerprint": fingerprint, "notified_at": notified_at})
    return 0


sys.exit(main())
