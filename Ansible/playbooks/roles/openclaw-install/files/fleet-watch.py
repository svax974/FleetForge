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
import uuid
from pathlib import Path

CONF = json.loads(Path(sys.argv[1]).read_text())
STATE_FILE = Path(CONF["state_file"])


def load_state() -> dict:
    try:
        return json.loads(STATE_FILE.read_text())
    except (OSError, ValueError):
        return {}


def save_state(state: dict) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(state))


def send(text: str) -> bool:
    """Message direct, sans modèle. Rend False s'il n'est pas parti."""
    account = ["--account", CONF["account"]] if CONF["account"] else []
    try:
        res = subprocess.run(
            [CONF["binary"], "message", "send", "--channel", CONF["channel"],
             *account, "--target", CONF["to"], "-m", text],
            check=False, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return res.returncode == 0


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


def main() -> int:
    if not CONF["to"]:
        # Automation installée avant la route Telegram : rien à interroger ni à
        # analyser, et l'état n'est pas touché — au premier passage avec une
        # route, les alertes ouvertes sont notifiées comme nouvelles.
        print("fleet-watch : aucune route de notification (openclaw_heartbeat_to vide), passage ignoré")
        return 0
    state = load_state()
    now = time.time()
    try:
        alerts = fetch_alerts()
    except Exception as e:  # noqa: BLE001 — toute panne de la source est le signal
        # Redit à chaque fenêtre de renvoi tant que ça dure, et noté seulement si le message est parti.
        if (now - state.get("am_down", 0) >= CONF["renotify_hours"] * 3600
                and send(f"⚠️ {source()} injoignable : {e}")):
            state["am_down"] = now
        save_state(state)
        return 0

    state.pop("am_down", None)
    ignored = set(CONF["ignore"])
    open_alerts = [
        a for a in alerts
        if not ({a["labels"].get("instance"), a["labels"].get("node")} & ignored)
    ]
    # Alertes que la source n'a pas détaillées : jamais prises pour du calme.
    left_out = CONF.get("left_out", 0)
    more = f"⚠️ {left_out} alertes de plus, non détaillées." if left_out else ""
    if not open_alerts and not left_out:
        # L'empreinte est CONSERVÉE : une alerte qui s'éteint puis se rallume
        # dans la fenêtre de renvoi n'est pas un nouvel ensemble. L'effacer ici
        # relançait une analyse complète à chaque oscillation autour du seuil
        # (constat du 20/10/2026 : SearxngEnginesUnresponsive, deux analyses à
        # 2 h d'écart, la seconde en timeout).
        save_state(state)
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
        save_state(state)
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

    msg_file = Path(CONF["state_file"]).with_suffix(".msg")
    msg_file.write_text(message)
    # Pas de `--deliver` : en échec, l'agent envoyait lui-même son message
    # d'erreur (« Request timed out… »), puis ce script le sien — deux messages
    # pour un incident. La réponse est lue sur stdout et envoyée ici, une fois.
    cmd = [CONF["binary"], "agent", "--agent", CONF["agent"], "--message-file", str(msg_file),
           "--session-id", str(uuid.uuid4()), "--thinking", CONF["thinking"],
           "--channel", CONF["channel"], "--timeout", str(CONF["timeout"])]
    if CONF["model"]:
        cmd += ["--model", CONF["model"]]
    try:
        res = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=CONF["timeout"] + 60)
        reply = res.stdout.strip()
        ok = res.returncode == 0 and reply
        if not ok and not reply:
            # La cause est sur stderr (réflexion refusée, crédit épuisé) : « réponse vide » ne dit rien.
            reply = " ".join((res.stderr.strip().splitlines() or [""])[-1].split())[:200]
    except subprocess.TimeoutExpired:
        reply, ok = "timed out", False
    if not ok:
        # Un délai dépassé n'est pas un modèle indisponible : le 21/10/2026, le
        # modèle répondait en 200 depuis 5 min, l'agent tournait en rond.
        if "timed out" in reply:
            reason = f"analyse interrompue au bout de {CONF['timeout']} s"
        else:
            reason = f"analyse impossible ({reply or 'réponse vide'})"
        sent = send(f"⚠️ Alertes ouvertes, {reason} :\n" + "\n".join(
            [f"- {a['labels'].get('alertname')} : {a['labels'].get('service') or a['labels'].get('job')}"
             f" sur {a['labels'].get('instance')}" for a in open_alerts] + ([more] if more else [])))
    elif reply.strip(" .«»\"").upper() == CONF["quiet_reply"].upper() and not left_out:
        # Tout est rétabli, rien n'est envoyé. L'empreinte n'est pas marquée
        # notifiée au premier « rien à signaler » : une alerte encore dans sa
        # rétention (`keep_firing_for`) qui retombe garde la même empreinte, et
        # serait sinon tue pendant `renotify_hours`. Le tick suivant réanalyse
        # donc une fois ; un second « rien à signaler » vaut notification.
        if state.get("quiet") != fingerprint:
            save_state({**state, "quiet": fingerprint})
            return 0
        sent = True
    else:
        sent = send(f"{reply}\n{more}".strip())
    # Message non parti : retenté dans une heure, pas à chaque passage (chaque reprise relance une analyse payante).
    notified_at = now if sent else now - CONF["renotify_hours"] * 3600 + 3600
    save_state({"fingerprint": fingerprint, "notified_at": notified_at})
    return 0


sys.exit(main())
