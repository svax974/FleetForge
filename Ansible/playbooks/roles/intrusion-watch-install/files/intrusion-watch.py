#!/usr/bin/env python3
#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""Veille d'intrusion d'une machine (rôle `intrusion-watch-install`) — NE PAS ÉDITER SUR L'HÔTE.

LECTURE SEULE : rien n'est bloqué ni modifié. N'écrit que son état (`state_dir`, 0700, fichiers 0600) et
son fichier de métriques (collecteur textfile de node_exporter). Le contenu des journaux est HOSTILE :
tout est borné (temps, lignes, octets, entrées d'état), aucun shell. Une source illisible publie
`intrusion_watch_source_ok 0`, jamais un « zéro tentative » muet, et ne prive pas des autres.

Un constat ne s'éteint JAMAIS tout seul (revue 2026-12-25) : seul `--clear` l'efface. Exception, le bruit : un port
refermé depuis `port_finding_hold_hours`.

Contrat des métriques : lu par le hub AgentHub (plan 2026-12-25-intrusion-watch), noms et étiquettes FIGÉS.

  intrusion-watch [--config F]                    un relevé (minuterie systemd)
  intrusion-watch --clear                         efface les constats en cours et les adopte (geste HUMAIN)
  intrusion-watch --before                        un relevé, qui ouvre la fenêtre d'un rôle Ansible
  intrusion-watch --accept KIND|all               adopte ce qui est apparu depuis `--before` (rôles Ansible)
  intrusion-watch --show-baseline                 comptes, privilèges et clés de la référence, à relire
  intrusion-watch --config F --check-config       valide la configuration (adresses connues)
"""
import argparse
import base64
import binascii
import datetime
import errno
import fcntl
import fnmatch
import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse

KINDS = ("ssh_login_unknown_source", "new_account", "new_privilege", "authorized_keys_changed",
         "new_listening_port", "website_altered")
LOGIN_KIND = "ssh_login_unknown_source"
# Constats d'ÉTAT (comparaison à la référence) : collecteur → kind.
STATE_KINDS = {"accounts": "new_account", "privileges": "new_privilege", "keys": "authorized_keys_changed",
               "ports": "new_listening_port", "website": "website_altered"}
CATEGORIES = {"ssh": "ssh", "firewall": "firewall", "web": "web", "fail2ban": "ban"}

COMMON_USERS = frozenset((
    "root admin administrator ubuntu debian user test guest oracle postgres mysql git deploy pi ftp www www-data "
    "nginx apache ansible support backup nagios zabbix hadoop jenkins dev ec2-user centos docker srvc").split())

PATHS = {
    "state_dir": "/var/lib/fleet-intrusion",
    "textfile_dir": "/var/lib/node_exporter/textfile_collector",
    "journalctl": "/usr/bin/journalctl",
    "journal_dirs": ["/var/log/journal", "/run/log/journal"],
    "sshd": "/usr/sbin/sshd",
    "ufw": "/usr/sbin/ufw",
    "ufw_conf": "/etc/ufw/ufw.conf",
    "fail2ban_client": "/usr/bin/fail2ban-client",
    "fail2ban_log": "/var/log/fail2ban.log",
    "nginx": "/usr/sbin/nginx",
    "nginx_log_dir": "/var/log/nginx",
    "nginx_sync_log_dir": "/var/log/nginx-sync",
    "passwd": "/etc/passwd",
    "group": "/etc/group",
    "sudoers": "/etc/sudoers",
    "sudoers_dir": "/etc/sudoers.d",
    "proc": "/proc",
    # Site public statique (website-install) : versions publiées, et leurs empreintes hors de la racine web.
    "website_root": "/var/www/website",
    "website_state_dir": "/var/lib/website",
}

# Bornes.
MAX_JOURNAL_LINES = 200_000
MAX_LINE = 65536
MAX_MESSAGE = 2048
JOURNAL_SECONDS = 30
TAIL_SECONDS = 40
MAX_TAIL_BYTES = 64 * 1024 * 1024
MAX_LOG_FILES = 200
MAX_FINDINGS = 100
MAX_LOGINS = 500
MAX_RECENT = 5000
RECENT_TTL = 600
MAX_TOP = 500
TOP_DAYS = 2
MAX_ACCOUNTS = 5000
MAX_KEYS = 5000
MAX_PORTS = 2000
MAX_KEY_FILE = 1024 * 1024
MAX_ACCEPTED = 50
ROLE_WINDOW = 2 * 3600
MAX_SYSTEM_FILE = 4 * 1024 * 1024
PORT_MEMORY = 30 * 86400
MAX_SITE_FILES = 5000
SITE_RECHECK_SECONDS = 3


# === Configuration ==========================================================

def load_config(path):
    with open(path, encoding="utf-8") as handle:
        raw = json.load(handle)
    networks = {"known_sources": [], "probe_sources": []}
    for name, found in networks.items():
        for entry in raw.get(name, []):
            try:
                found.append(ipaddress.ip_network(str(entry).strip(), strict=False))
            except ValueError:
                raise SystemExit(f"intrusion-watch : source connue « {entry} » ni adresse ni CIDR "
                                 "(un nom d'hôte n'est pas résolu : déclarer l'adresse)")
    paths = dict(PATHS)
    paths.update(raw.get("paths", {}))
    return {"known": networks["known_sources"], "probes": networks["probe_sources"], "hold": max(0, float(raw.get("port_finding_hold_hours", 72))) * 3600, "paths": paths}


def parse_ip(text):
    try:
        ip = ipaddress.ip_address(text.split("%", 1)[0])
    except (ValueError, AttributeError):
        return None
    mapped = getattr(ip, "ipv4_mapped", None)
    return mapped or ip


def is_known(ip, cfg):
    """Source d'où une connexion SSH ouverte n'est pas un constat."""
    return ip is not None and (ip.is_loopback or any(ip.version == n.version and ip in n for n in cfg["known"]))


def is_ours(ip, cfg):
    """Source dont les sondes et les paquets bloqués ne comptent pas : les connues, et les machines du parc."""
    return is_known(ip, cfg) or (ip is not None and any(ip.version == n.version and ip in n for n in cfg["probes"]))


def safe(text, limit=64):
    """Chaîne hostile rendue affichable : jeu de caractères fermé, longueur bornée."""
    return re.sub(r"[^A-Za-z0-9_.@$:/+,=-]", "?", str(text))[:limit]


# === État ====================================================================

def new_state(now):
    return {"version": 1, "since": now, "last_success": None,
            "counters": {c: 0 for c in CATEGORIES.values()}, "cursors": {}, "files": {},
            "baseline": {"accounts": None, "privileges": None, "keys": None, "ports": None, "logins": {}, "website": []},
            "findings": {k: {} for k in KINDS}, "unrecorded": {k: 0 for k in KINDS},
            "sources": {}, "tops": {}, "recent": {}, "accepted": [], "last_run": None, "before": None}


def read_state(state_dir, now):
    try:
        with open(os.path.join(state_dir, "state.json"), encoding="utf-8") as handle:
            state = json.load(handle)
        if state.get("version") != 1:
            raise ValueError("version")
        # État d'avant `website_altered` : complété sur place. Le réapprendre effacerait les constats ouverts.
        state["baseline"].setdefault("website", [])
        for kind in KINDS:
            state["findings"].setdefault(kind, {})
            state["unrecorded"].setdefault(kind, 0)
        return state
    except FileNotFoundError:
        return new_state(now)
    except ValueError:
        # Gardé de côté : repartir de zéro réapprend la référence, ce qui doit pouvoir se constater.
        os.replace(os.path.join(state_dir, "state.json"), os.path.join(state_dir, "state.corrupt"))
        print("intrusion-watch : état illisible, mis de côté (state.corrupt)", file=sys.stderr)
        return new_state(now)


def atomic_write(directory, name, content, mode):
    fd, tmp = tempfile.mkstemp(prefix="." + name + ".", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fchmod(handle.fileno(), mode)
            os.fsync(handle.fileno())
        os.replace(tmp, os.path.join(directory, name))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# === Compteurs, tops, dédoublonnage ==========================================

def bounded_add(table, key, amount, zero):
    """Ajoute à une table plafonnée : pleine, elle est élaguée aux plus fortes valeurs."""
    if key not in table:
        if len(table) >= MAX_TOP * 2:
            weight = lambda item: sum(item[1]) if isinstance(item[1], list) else item[1]
            keep = sorted(table.items(), key=weight, reverse=True)[:MAX_TOP]
            table.clear()
            table.update(keep)
        table[key] = list(zero) if isinstance(zero, list) else zero
    if isinstance(zero, list):
        table[key] = [a + b for a, b in zip(table[key], amount)]
    else:
        table[key] += amount


def day_bucket(state, now):
    day = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).strftime("%Y-%m-%d")
    tops = state["tops"]
    bucket = tops.setdefault(day, {"ips": {}, "users": {}, "other_users": 0})
    for old in sorted(tops)[:-TOP_DAYS]:
        del tops[old]
    return bucket


ORDER = ("ssh", "firewall", "web", "ban")


def attempt(state, category, ip, now):
    state["counters"][category] += 1
    if ip is not None:
        bounded_add(day_bucket(state, now)["ips"], str(ip), [int(c == category) for c in ORDER], [0, 0, 0, 0])


def targeted(state, user, accounts, now):
    """Un nom visé n'est gardé que s'il existe ou s'il est banal : on tape des mots de passe en identifiant."""
    bucket = day_bucket(state, now)
    if user in accounts or user in COMMON_USERS:
        bounded_add(bucket["users"], user, 1, 0)
    else:
        bucket["other_users"] += 1


# === Journal (ssh, pare-feu) ==================================================

def journal_run(cfg, matches, cursor, since, handle):
    """Lit le journal après `cursor` (ou depuis `since`) ; rend (ok, lignes lues, dernier curseur, dernière date,
    interrompu avant la fin)."""
    cmd = [cfg["paths"]["journalctl"], "--no-pager", "-q", "-o", "json",
           "--output-fields=MESSAGE,_UID,SYSLOG_IDENTIFIER", *matches]
    cmd.append(f"--after-cursor={cursor}" if cursor else f"--since=@{since:.6f}")
    deadline = time.monotonic() + JOURNAL_SECONDS
    count, last_cursor, last_ts, stopped = 0, None, None, False
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        while True:
            if count >= MAX_JOURNAL_LINES or time.monotonic() > deadline:
                stopped = True
                break
            line = proc.stdout.readline(MAX_LINE)
            if not line:
                break
            if not line.endswith(b"\n"):
                while line and not line.endswith(b"\n"):
                    line = proc.stdout.readline(MAX_LINE)
                continue
            try:
                entry = json.loads(line)
                current = entry["__CURSOR"]
                ts = int(entry["__REALTIME_TIMESTAMP"]) / 1e6
            except (ValueError, KeyError, TypeError):
                continue
            count += 1
            last_cursor, last_ts = current, ts
            message = entry.get("MESSAGE")
            if isinstance(message, list):  # octets non UTF-8
                try:
                    message = bytes(message[:MAX_MESSAGE]).decode(errors="replace")
                except (ValueError, TypeError):
                    continue
            if isinstance(message, str):
                handle(message[:MAX_MESSAGE], ts)
    finally:
        if stopped:
            proc.kill()
        proc.stdout.close()
        code = proc.wait()
    return not stopped and code == 0, count, last_cursor, last_ts, stopped


def journal_source(cfg, state, name, matches, handle, now):
    if not any(os.path.isdir(d) for d in cfg["paths"]["journal_dirs"]):
        return False
    position = state["cursors"].setdefault(name, {"cursor": None, "ts": now})
    try:
        ok, count, cursor, ts, stopped = journal_run(cfg, matches, position["cursor"], position["ts"], handle)
        if not ok and not stopped and not count and position["cursor"]:
            # Curseur refusé (journal purgé) : reprise juste après la dernière entrée lue.
            ok, count, cursor, ts, stopped = journal_run(cfg, matches, None, position["ts"] + 1e-6, handle)
    except OSError:
        return False
    if cursor:
        position["cursor"], position["ts"] = cursor, ts
    elif ok and not position["cursor"]:
        position["ts"] = now
    return ok


ADDR = r"(?P<ip>[0-9A-Fa-f.:]+(?:%[A-Za-z0-9_.-]+)?)"
# Le nom d'utilisateur est choisi par l'attaquant (« x from 10.0.0.1 port 1 ssh2 ») : `.*` glouton, ancré à la fin,
# prend la DERNIÈRE adresse, celle qu'écrit sshd. Pour une connexion acceptée le nom est un vrai compte.
SSH_ACCEPTED = re.compile(r"^Accepted (?P<method>[A-Za-z0-9/_-]+) for (?P<user>.+?) from " + ADDR
                          + r" port (?P<port>\d+) ssh2(?:: .*)?$")
SSH_REJECTED = [re.compile(p) for p in (
    # Ni clé ni certificat : son identifiant, texte libre de l'attaquant, suit l'adresse. La fermeture de la même
    # connexion la compte.
    r"^Failed (?!publickey|hostbased)[A-Za-z0-9/_-]+ for (?:invalid user )?(?P<user>.*) from " + ADDR
    + r" port (?P<port>\d+)(?: ssh2)?$",
    r"^Invalid user (?P<user>.*) from " + ADDR + r"(?: port (?P<port>\d+))?$",
    r"^(?:error: )?maximum authentication attempts exceeded for (?:invalid user )?(?P<user>.*) from " + ADDR
    + r" port (?P<port>\d+)(?: ssh2)?(?: \[preauth\])?$",
    r"^(?:Connection (?:closed|reset) by|Disconnected from|Disconnecting)(?: (?:invalid|authenticating) user (?P<user>.*))? "
    + ADDR + r" port (?P<port>\d+)(?::.*)? \[preauth\]$",
)]
SSH_DROPPED = [re.compile(p) for p in (
    r"^(?:Connection (?:closed|reset) by) " + ADDR + r" port (?P<port>\d+)$",
    r"^Received disconnect from " + ADDR + r" port (?P<port>\d+):\d+: .*\[preauth\]$",
    r"^banner exchange: Connection from " + ADDR + r" port (?P<port>\d+): ",
    r"^Unable to negotiate with " + ADDR + r" port (?P<port>\d+)",
    r"^(?:fatal: |error: )?Timeout before authentication for (?:connection from )?" + ADDR + r"(?: (?:to \S+, pid = \d+|port (?P<port>\d+)))?",
    r"^drop connection #\d+ from \[" + ADDR + r"\]:(?P<port>\d+) ",
)]


def ssh_message(cfg, state, accounts, message, ts):
    """Une tentative par CONNEXION (adresse, port), quel que soit le nombre de lignes qu'elle journalise."""
    recent = state["recent"]
    match = SSH_ACCEPTED.match(message)
    if match:
        ip = parse_ip(match["ip"])
        recent[f"{match['ip']} {match['port']}"] = [ts, True]
        if ip is not None and not is_known(ip, cfg):
            login_finding(cfg, state, safe(match["user"]), str(ip), safe(match["method"], 32), ts)
        return
    if message.startswith("Disconnecting ") and "Change of username" in message:
        return  # deux noms libres encadrent l'adresse, pas fiable ; « Invalid user » a déjà compté la connexion
    dropped = False
    for pattern in SSH_REJECTED:
        match = pattern.match(message)
        if match:
            break
    else:
        for pattern in SSH_DROPPED:
            match = pattern.match(message)
            if match:
                dropped = True
                break
    if not match:
        # Nom si long que sshd a tronqué la ligne avant l'adresse : la tentative compte quand même.
        if message.startswith(("Invalid user ", "Failed password for ")):
            attempt(state, "ssh", None, ts)
        return
    fields = match.groupdict()
    ip = parse_ip(fields["ip"])
    user = fields.get("user")
    if ip is None or (ip.is_loopback and not user) or (not user and is_ours(ip, cfg)):
        return  # sondes de port de la supervision et d'Ansible
    key = f"{fields['ip']} {fields.get('port') or '-'}"
    seen = recent.get(key)
    if seen is None or ts - seen[0] > RECENT_TTL:
        attempt(state, "ssh", ip, ts)
        seen = recent[key] = [ts, False]
    if user and not seen[1] and not dropped:
        seen[1] = True
        targeted(state, user, accounts, ts)


def login_finding(cfg, state, user, ip, method, ts):
    item = f"{user} {ip}"
    logins = state["baseline"]["logins"]
    if item in logins:
        logins[item] = ts
        return
    findings = state["findings"][LOGIN_KIND]
    if item not in findings and len(findings) >= MAX_FINDINGS:
        item, user, ip = "autres", "autres", "autres"
    entry = findings.setdefault(item, {"first": ts, "last": ts, "count": 0,
                                       "detail": {"user": user, "ip": ip, "method": method}})
    entry["last"] = max(entry["last"], ts)
    entry["count"] += 1


def kernel_message(cfg, state, message, ts):
    if "[UFW BLOCK]" not in message and "[UFW LIMIT BLOCK]" not in message:
        return
    fields = {}
    for name, value in re.findall(r"\b(SRC|DST|MAC)=([0-9A-Fa-f.:]*)", message):
        fields.setdefault(name, value)  # la première : une erreur ICMP recopie ensuite le paquet qu'elle cite
    source, target = parse_ip(fields.get("SRC", "")), parse_ip(fields.get("DST", ""))
    mac = fields.get("MAC", "").lower()
    if mac.startswith(("ff:ff:ff:ff:ff:ff", "01:00:5e", "33:33")):
        return
    if target is not None and (target.is_multicast or str(target) == "255.255.255.255"):
        return
    if source is None or source.is_unspecified or is_ours(source, cfg):
        return
    attempt(state, "firewall", source, ts)


# === Journaux en fichiers (fail2ban, nginx) ===================================

def signature(handle, offset):
    """[longueur, empreinte] du début déjà lu : un fichier réécrit sur place se reconnaît."""
    handle.seek(0)
    size = min(64, offset)
    return [size, hashlib.sha256(handle.read(size)).hexdigest()[:16]]


def open_log(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError("pas un fichier ordinaire")
    return os.fdopen(fd, "rb")


def read_lines(handle, offset, budget, on_line):
    """Lignes complètes depuis `offset` ; rend (nouvel offset, fin atteinte)."""
    handle.seek(offset)
    while budget["bytes"] > 0 and time.monotonic() < budget["deadline"]:
        line = handle.readline(MAX_LINE)
        if not line:
            return offset, True
        if not line.endswith(b"\n"):
            if len(line) < MAX_LINE:
                return offset, True  # ligne en cours d'écriture : au prochain passage
            while line and not line.endswith(b"\n"):
                offset += len(line)
                budget["bytes"] -= len(line)
                line = handle.readline(MAX_LINE)
            offset += len(line)
            continue
        offset += len(line)
        budget["bytes"] -= len(line)
        on_line(line.decode(errors="replace"))
    return offset, False


def rotated_sibling(path, inode):
    directory, name = os.path.split(path)
    for other in os.listdir(directory):
        if other != name and other.startswith(name) and not other.endswith((".gz", ".xz", ".zst", ".bz2")):
            candidate = os.path.join(directory, other)
            try:
                if os.stat(candidate).st_ino == inode:
                    return candidate
            except FileNotFoundError:
                continue
    return None


def tail(path, saved, initial, budget, on_line):
    """Suit un journal (inode + offset, rotation et troncature) ; rend (position, fin atteinte). `saved` None =
    fichier jamais vu."""
    info = os.stat(path)
    if saved is None:
        saved = {"ino": info.st_ino, "off": info.st_size if initial else 0, "sig": None}
    if saved["ino"] != info.st_ino:
        previous = rotated_sibling(path, saved["ino"])
        if previous:
            with open_log(previous) as handle:
                saved["off"], done = read_lines(handle, saved["off"], budget, on_line)
            if not done:
                return saved, False
        saved = {"ino": info.st_ino, "off": 0, "sig": None}
    with open_log(path) as handle:
        if info.st_size < saved["off"] or (saved["sig"] and signature(handle, saved["sig"][0]) != saved["sig"]):
            saved["off"] = 0
        saved["off"], done = read_lines(handle, saved["off"], budget, on_line)
        saved["sig"] = signature(handle, saved["off"]) if saved["off"] else None
    return saved, done


def file_source(state, name, groups, on_line):
    """`groups` : [(répertoire, motif, obligatoire)]. Rend False dès qu'une lecture attendue échoue."""
    initial = name not in state["files"]
    known = state["files"].get(name, {})
    budget = {"bytes": MAX_TAIL_BYTES, "deadline": time.monotonic() + TAIL_SECONDS}
    ok, result, paths = True, {}, []
    for directory, pattern, required in groups:
        try:
            names = sorted(n for n in os.listdir(directory)
                           if fnmatch.fnmatchcase(n, pattern) and not n.startswith("cf-aop-"))
        except FileNotFoundError:
            ok = ok and not required
            continue
        except OSError:
            ok = False
            continue
        if required and not names:
            ok = False
        paths += [os.path.join(directory, n) for n in names]
    ok = ok and len(paths) <= MAX_LOG_FILES
    by_inode = {entry["ino"]: entry for entry in known.values()}
    for path in paths[:MAX_LOG_FILES]:
        saved = known.get(path)
        try:
            if saved is None:
                saved = by_inode.get(os.stat(path).st_ino)
                saved = dict(saved) if saved else None
            result[path], done = tail(path, saved, initial, budget, on_line)
            ok = ok and done  # retard de lecture : les comptes sont incomplets, cela se dit
        except OSError:
            ok = False
            if path in known:
                result[path] = known[path]
    for path, entry in known.items():
        # Fichier momentanément absent (rotation en cours) : position gardée.
        if path not in result and os.path.dirname(path) in {g[0] for g in groups} and len(result) < MAX_LOG_FILES:
            result[path] = entry
    # Rien de lisible au tout premier passage : il reste « premier », l'historique ne sera pas compté d'un bloc.
    if result or ok:
        state["files"][name] = result
    return ok


F2B_BAN = re.compile(r"^\S+ \S+ fail2ban\.actions\s*\[\d+\]:\s+NOTICE\s+\[[^\]]{1,64}\] Ban " + ADDR + r"\s*$")
WEB_LINE = re.compile(r'^(?P<ip>\S+) [^"]*"(?P<request>[^"]*)" (?P<status>\d{3}) ')
# Liste FERMÉE des sondes, appliquée au chemin décodé et en minuscules ; comptées seulement si statut >= 400.
WEB_PROBES = re.compile("|".join((
    r"/\.env(?:$|[./?_~-])", r"/\.git(?:/|$|config)", r"\.\./|\.\.\\", r"phpunit", r"eval-stdin\.php",
    r"wp-login\.php", r"xmlrpc\.php", r"wp-config\.php", r"/etc/passwd", r"/\.aws/", r"/\.ssh/", r"/\.htpasswd",
    r"(?:/wp-json|rest_route=)/batch", r"/(?:phpmyadmin|pma)(?:/|$)", r"/cgi-bin/", r"/boaform/", r"/actuator/env", r"\$\{jndi:")))


def fail2ban_line(state, line):
    match = F2B_BAN.match(line.rstrip("\n"))
    if match and parse_ip(match["ip"]) is not None:
        attempt(state, "ban", parse_ip(match["ip"]), time.time())


def web_line(cfg, state, line):
    match = WEB_LINE.match(line)
    if not match or int(match["status"]) < 400:
        return
    parts = match["request"].split(" ")
    target = (parts[1] if len(parts) > 1 else parts[0])[:2048]
    for _ in range(2):
        target = urllib.parse.unquote(target)
    ip = parse_ip(match["ip"])
    if ip is None or is_ours(ip, cfg) or not WEB_PROBES.search(target.lower()):
        return
    attempt(state, "web", ip, time.time())


# === Constats d'état ==========================================================

def read_text(path, limit=MAX_SYSTEM_FILE):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise IsADirectoryError(path)
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise OSError(f"{path} : trop volumineux")
    return data.decode(errors="replace")


def read_passwd(cfg):
    rows = []
    for line in read_text(cfg["paths"]["passwd"]).splitlines():
        parts = line.split(":")
        if len(parts) == 7 and parts[2].isdigit() and parts[3].isdigit():
            rows.append(parts)
    if not rows or len(rows) > MAX_ACCOUNTS:
        raise OSError("passwd vide ou démesuré")
    return rows


def collect_accounts(cfg, passwd):
    items = {}
    for name, _, uid, _, _, _, shell in passwd:
        if os.path.basename(shell) not in ("nologin", "false", "sync", "halt", "shutdown"):
            items[f"login:{safe(name)}"] = {"account": safe(name), "why": "shell"}
        if int(uid) == 0:
            items[f"uid0:{safe(name)}"] = {"account": safe(name), "why": "uid0"}
    return items


# Groupes qui valent root.
ROOT_GROUPS = ("sudo", "admin", "wheel", "docker", "lxd", "incus", "incus-admin", "disk")


def collect_privileges(cfg, passwd):
    items = {}
    for line in read_text(cfg["paths"]["group"]).splitlines():
        parts = line.split(":")
        if len(parts) == 4 and parts[0] in ROOT_GROUPS:
            members = set(filter(None, parts[3].split(",")))
            members |= {row[0] for row in passwd if parts[2].isdigit() and int(row[3]) == int(parts[2])}
            for user in members:
                items[f"group:{parts[0]}:{safe(user)}"] = {"group": parts[0], "account": safe(user)}
    paths = [cfg["paths"]["sudoers"]]
    try:
        # Mêmes exclusions que sudo : noms avec un point ou finissant par « ~ ».
        paths += [os.path.join(cfg["paths"]["sudoers_dir"], n) for n in sorted(os.listdir(cfg["paths"]["sudoers_dir"]))
                  if "." not in n and not n.endswith("~")]
    except FileNotFoundError:
        pass
    if len(paths) > 500:
        raise OSError("sudoers.d démesuré")
    for path in paths:
        try:
            digest = hashlib.sha256(read_text(path).encode()).hexdigest()[:12]
        except FileNotFoundError:
            continue
        items[f"sudoers:{safe(path, 200)}:{digest}"] = {"path": safe(path, 200), "sha": digest}
    return items


KEY_TYPE = re.compile(r"^(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-[a-z0-9-]+|sk-[a-z0-9@.-]+)(?:-cert-v01@openssh\.com)?$")


def fingerprints(text):
    """Empreintes de TOUTES les paires type + base64 (une clé leurre dans `command="…"` n'en masque aucune).
    Mêmes séparateurs que sshd (fin de ligne, espace, tabulation) ; son décodeur saute les autres blancs. Une ligne
    que ce code ne sait pas lire est suivie par son empreinte : jamais ignorée en silence."""
    for line in text.split("\n"):
        stripped = line.strip(" \t\r")
        if not stripped or stripped.startswith("#"):
            continue
        tokens = [t for t in re.split(r"[ \t]+", stripped) if t]
        found, unread = False, False
        for kind, blob in zip(tokens, tokens[1:]):
            if KEY_TYPE.match(kind.strip('"')):
                try:
                    raw = base64.b64decode(re.sub(r"[\r\v\f]", "", blob.strip('"')), validate=True)
                except (binascii.Error, ValueError):
                    unread = True
                    continue
                found = True
                yield "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
        if unread or not found:
            yield "line:" + hashlib.sha256(stripped.encode()).hexdigest()[:16]


def collect_keys(cfg, passwd):
    items = {}
    for row in passwd:
        name, home = safe(row[0]), row[5]
        for filename in ("authorized_keys", "authorized_keys2"):
            try:
                fd = os.open(os.path.join(home, ".ssh", filename), os.O_RDONLY | os.O_NONBLOCK)
            except OSError as error:
                # Liens en boucle, composant non répertoire : sshd ne lirait rien non plus.
                if isinstance(error, (FileNotFoundError, NotADirectoryError)) or error.errno in (errno.ELOOP, errno.ENAMETOOLONG, errno.ENXIO):
                    continue
                raise
            with os.fdopen(fd, "rb") as handle:
                info = os.fstat(handle.fileno())
                if not stat.S_ISREG(info.st_mode):
                    continue
                data = handle.read(MAX_KEY_FILE + 1)
            if len(data) > MAX_KEY_FILE:
                # Des clés peuvent se cacher au-delà : constat, renouvelé à chaque modification du fichier.
                items[f"{name}:{filename}:big:{info.st_size}:{int(info.st_mtime)}"] = {"account": name, "why": "keys-file-too-big"}
            text = data[:MAX_KEY_FILE].decode(errors="replace")
            for fingerprint in fingerprints(text):
                items[f"{name}:{fingerprint}"] = {"account": name, "fp": fingerprint[:23]}
                if len(items) > MAX_KEYS:
                    raise OSError("trop de clés")
    return items


def socket_address(text):
    """Adresse de /proc/net/tcp{,6} : mots de 32 bits petit-boutistes."""
    raw = bytes.fromhex(text)
    return parse_ip(str(ipaddress.ip_address(b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4)))))


def started_at(proc, pid):
    """Départ du processus (/proc/PID/stat, champ 22, en tops depuis le démarrage) ; illisible : après tous les autres."""
    try:
        with open(os.path.join(proc, pid, "stat"), encoding="utf-8", errors="replace") as handle:
            # Le champ 2, entre parenthèses, peut contenir espaces et parenthèses : on repart de la DERNIÈRE.
            return int(handle.read(1024).rpartition(")")[2].split()[19])
    except (OSError, ValueError, IndexError):
        return float("inf")


def socket_owners(proc, wanted):
    """{inode: (rang, nom)}. Un socket partagé (Postfix, nginx : le parent le passe à ses fils) revient au plus ANCIEN
    de ses porteurs, celui qui l'a ouvert. Le premier PID rencontré ne convient pas : après rebouclage des numéros, un
    fils passe devant son parent et le port paraît nouveau (`smtpd` au lieu de `master`)."""
    owners = {}
    for pid in os.listdir(proc):
        if not pid.isdigit():
            continue
        try:
            fds = os.path.join(proc, pid, "fd")
            held = set()
            for fd in os.listdir(fds):
                try:
                    link = os.readlink(os.path.join(fds, fd))
                except OSError:
                    continue  # descripteur fermé pendant le parcours
                if link.startswith("socket:[") and link[8:-1] in wanted:
                    held.add(link[8:-1])
            if not held:
                continue
            with open(os.path.join(proc, pid, "comm"), encoding="utf-8", errors="replace") as handle:
                name = safe(handle.read(32).strip(), 32)
        except OSError:
            continue  # processus disparu pendant le parcours
        rank = (started_at(proc, pid), int(pid))
        for inode in held:
            if inode not in owners or rank < owners[inode][0]:
                owners[inode] = (rank, name)
    return owners


def collect_ports(cfg, passwd):
    proc = cfg["paths"]["proc"]
    listeners = {}
    for name in ("tcp", "tcp6"):
        try:
            with open(os.path.join(proc, "net", name), encoding="ascii") as handle:
                next(handle, None)
                for line in handle:
                    fields = line.split()
                    if len(fields) < 10 or fields[3] != "0A":
                        continue
                    address, port = fields[1].split(":")
                    ip = socket_address(address)
                    if ip is not None and not ip.is_loopback:
                        listeners[fields[9]] = int(port, 16)
                    if len(listeners) > MAX_PORTS:
                        raise OSError("trop de ports")
        except FileNotFoundError:
            if name == "tcp":
                raise
    owners = socket_owners(proc, set(listeners))
    items = {}
    for inode, port in listeners.items():
        process = owners.get(inode, (None, "?"))[1]
        items[f"{port}/{process}"] = {"port": port, "process": process}
    return items


MANIFEST_LINE = re.compile(r"(?P<sha>[0-9a-f]{64})  (?P<path>[^\n]+)")


def site_files(base):
    """{chemin relatif: fichier ordinaire ?} de tout ce qui n'est pas un répertoire, sans suivre aucun lien."""
    found, pending = {}, [""]
    while pending:
        folder = pending.pop()
        with os.scandir(os.path.join(base, folder)) as entries:
            for entry in entries:
                path = os.path.join(folder, entry.name)
                if entry.is_dir(follow_symlinks=False):
                    pending.append(path)
                else:
                    found[path] = entry.is_file(follow_symlinks=False)
                if len(found) + len(pending) > MAX_SITE_FILES:
                    raise ValueError("site : trop de fichiers")
    return found


def file_sha(path):
    digest = hashlib.sha256()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def site_deviations(paths):
    """Écarts entre le site SERVI et les empreintes de la version déployée. Pas de site ici : aucun."""
    def gap(path, why, sha=""):
        shown = path.encode("utf-8", "backslashreplace").decode()
        return {f"{shown[:300]} {why} {sha}": {"path": safe(shown, 200), "why": why, **({"sha": sha} if sha else {})}}

    link = os.path.join(paths["website_root"], "current")
    if not os.path.lexists(link):
        return {}
    release = os.path.basename(os.readlink(link)) if os.path.islink(link) else ""
    if not re.fullmatch(r"[0-9a-f]{16}", release) or os.readlink(link) != f"releases/{release}":
        return gap("current", "not-a-release")
    try:
        lines = read_text(os.path.join(paths["website_state_dir"], "manifests", release + ".sha256")).splitlines()
        expected = {match["path"]: match["sha"] for match in map(MANIFEST_LINE.fullmatch, lines)}
    except (OSError, TypeError):  # absentes ou illisibles : rien ne prouve ce qui est servi
        return gap("manifest", "unreadable")
    base = os.path.join(paths["website_root"], "releases", release)
    served, found = site_files(base), {}
    for path in served.keys() - expected.keys():
        found.update(gap(path, "added"))
    for path, sha in expected.items():
        if path not in served:
            found.update(gap(path, "missing"))
            continue
        actual = file_sha(os.path.join(base, path)) if served[path] else "not-a-file"
        if actual != sha:
            found.update(gap(path, "modified", actual[:12]))
    return found


def collect_website(cfg, _passwd):
    """Un écart n'est retenu que s'il est encore là quelques secondes après : une version en cours de pose n'en est pas un."""
    try:
        found = site_deviations(cfg["paths"])
    except FileNotFoundError:  # version retirée pendant la lecture
        found = None
    if found == {}:
        return {}
    time.sleep(SITE_RECHECK_SECONDS)
    again = site_deviations(cfg["paths"])
    return again if found is None else {item: detail for item, detail in again.items() if item in found}


COLLECTORS = {"accounts": collect_accounts, "privileges": collect_privileges, "keys": collect_keys,
              "ports": collect_ports, "website": collect_website}


def adopt(state, name, item, now):
    base = state["baseline"]
    if name == "logins":
        base["logins"][item] = now
        for old in sorted(base["logins"], key=base["logins"].get)[:-MAX_LOGINS]:
            del base["logins"][old]
    elif name == "ports":
        base["ports"][item] = now
    elif item not in base[name]:
        base[name].append(item)


def evaluate(cfg, state, name, current, now):
    """Compare un relevé à la référence : apparitions → constats, disparitions → oubliées de la référence.
    Un constat reste, même si l'élément a disparu (clé posée puis retirée) : seul l'opérateur l'efface."""
    kind = STATE_KINDS[name]
    findings, base = state["findings"][kind], state["baseline"][name]
    if base is None:  # premier relevé : appris en silence (jamais le site : sa référence est la version déployée)
        state["baseline"][name] = {i: now for i in current} if name == "ports" else sorted(current)
        return
    if name == "ports":
        # Un service qui redémarre ne redevient pas « nouveau » : un port est oublié après 30 jours d'absence.
        ports = {item.split("/", 1)[0] for item in base}
        for item in current:
            port, process = item.split("/", 1)
            if item in base or (process == "?" and port in ports):
                base[item] = now
        for item in [i for i, seen in base.items() if now - seen > PORT_MEMORY]:
            del base[item]
    else:
        base[:] = [i for i in base if i in current]
    known = set(base)
    if name == "ports":  # ports éphémères : refermés depuis longtemps, ils ne sont que du bruit
        for item in [i for i, entry in findings.items() if i not in current and now - entry["last"] >= cfg["hold"]]:
            del findings[item]
    state["unrecorded"][kind] = 0
    for item in sorted(set(current) - known):
        if item in findings:
            findings[item]["last"] = now
        elif len(findings) < MAX_FINDINGS:
            findings[item] = {"first": now, "last": now, "count": 1, "detail": current[item]}
        else:  # jamais adopté sans avoir été dit : recompté à chaque relevé
            state["unrecorded"][kind] += 1


# === Sorties ==================================================================

def finding_count(state, kind):
    return len(state["findings"][kind]) + state["unrecorded"][kind]


def metrics(state):
    lines = ["# HELP intrusion_watch_since_timestamp_seconds Premier relevé de la machine.",
             "# TYPE intrusion_watch_since_timestamp_seconds gauge",
             f"intrusion_watch_since_timestamp_seconds {int(state['since'])}"]
    if state["last_success"]:
        lines += ["# TYPE intrusion_watch_last_success_timestamp_seconds gauge",
                  f"intrusion_watch_last_success_timestamp_seconds {int(state['last_success'])}"]
    lines.append("# TYPE intrusion_watch_source_ok gauge")
    lines += [f'intrusion_watch_source_ok{{source="{s}"}} {int(ok)}' for s, ok in sorted(state["sources"].items())]
    lines.append("# TYPE intrusion_attempts_total counter")
    for source, category in CATEGORIES.items():
        if source in state["sources"] or state["counters"][category]:
            lines.append(f'intrusion_attempts_total{{category="{category}"}} {state["counters"][category]}')
    lines.append("# TYPE intrusion_findings gauge")
    lines += [f'intrusion_findings{{kind="{k}"}} {finding_count(state, k)}' for k in KINDS]
    return "\n".join(lines) + "\n"


def report(state, now):
    ips, users, other = {}, {}, 0
    for bucket in state["tops"].values():
        for ip, values in bucket["ips"].items():
            ips[ip] = [a + b for a, b in zip(ips.get(ip, [0, 0, 0, 0]), values)]
        for user, count in bucket["users"].items():
            users[user] = users.get(user, 0) + count
        other += bucket["other_users"]
    findings = []
    for kind in KINDS:
        for entry in sorted(state["findings"][kind].values(), key=lambda e: -e["last"])[:10]:
            findings.append({"kind": kind, "first": int(entry["first"]), "last": int(entry["last"]),
                             "count": entry["count"], **entry["detail"]})
    return {
        "generated": int(state["last_run"] or state["since"]), "since": int(state["since"]), "sources": state["sources"],
        "attempts": state["counters"], "findings_total": {k: finding_count(state, k) for k in KINDS},
        "findings": findings,
        "top_ips": [{"ip": ip, **dict(zip(ORDER, v))} for ip, v in
                    sorted(ips.items(), key=lambda e: -sum(e[1]))[:10]],
        "top_users": [{"name": n, "count": c} for n, c in sorted(users.items(), key=lambda e: -e[1])[:10]],
        "other_users": other, "accepted": state["accepted"][-10:],
    }


def publish(cfg, state, now):
    state_dir = cfg["paths"]["state_dir"]
    atomic_write(state_dir, "state.json", json.dumps(state, separators=(",", ":")), 0o600)
    atomic_write(state_dir, "report.json", json.dumps(report(state, now), separators=(",", ":")), 0o600)
    atomic_write(cfg["paths"]["textfile_dir"], "intrusion_watch.prom", metrics(state), 0o644)


# === Relevé ===================================================================

def expected_sources(paths):
    """Sources attendues ICI : {nom: lisible d'emblée}."""
    found = {}
    if os.path.exists(paths["sshd"]):
        found["ssh"] = True
    if os.path.exists(paths["ufw"]):
        try:
            conf = read_text(paths["ufw_conf"])
            if re.search(r"^ENABLED=yes", conf, re.M):
                found["firewall"] = not re.search(r"^LOGLEVEL=off", conf, re.M)
        except OSError:
            found["firewall"] = False
    if os.path.exists(paths["fail2ban_client"]):
        found["fail2ban"] = True
    if os.path.exists(paths["nginx"]):
        found["web"] = True
    return found


def read_sources(cfg, state, accounts, now):
    paths = cfg["paths"]
    readers = {
        "ssh": lambda: journal_source(
            cfg, state, "ssh", ["_UID=0", "SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session",
                                "SYSLOG_IDENTIFIER=sshd-auth"],
            lambda message, ts: ssh_message(cfg, state, accounts, message, ts), now),
        "firewall": lambda: journal_source(
            cfg, state, "firewall", ["_TRANSPORT=kernel"],
            lambda message, ts: kernel_message(cfg, state, message, ts), now),
        "fail2ban": lambda: file_source(
            state, "fail2ban", [(os.path.dirname(paths["fail2ban_log"]), os.path.basename(paths["fail2ban_log"]), True)],
            lambda line: fail2ban_line(state, line)),
        "web": lambda: file_source(
            state, "web", [(paths["nginx_log_dir"], "*access*.log", True), (paths["nginx_sync_log_dir"], "*.log", False)],
            lambda line: web_line(cfg, state, line)),
    }
    state["sources"] = {}
    for name, readable in expected_sources(paths).items():
        try:
            state["sources"][name] = bool(readers[name]() and readable)
        except Exception as error:  # une source en panne ne prive pas des autres
            print(f"intrusion-watch : source {name} : {type(error).__name__} {safe(error, 200)}", file=sys.stderr)
            state["sources"][name] = False
    state["recent"] = dict(sorted(((k, v) for k, v in state["recent"].items() if now - v[0] <= RECENT_TTL),
                                  key=lambda e: e[1][0])[-MAX_RECENT:])


def snapshot(cfg):
    """{collecteur: éléments} des constats d'état lus, plus la liste de ceux qui ont échoué."""
    current, failed = {}, []
    try:
        passwd = read_passwd(cfg)
    except OSError as error:
        print(f"intrusion-watch : passwd : {safe(error, 200)}", file=sys.stderr)
        passwd, failed = [], ["accounts", "privileges", "keys"]
    for name, collect in COLLECTORS.items():
        if name in failed:
            continue
        try:
            current[name] = collect(cfg, passwd)
        except (OSError, ValueError) as error:
            print(f"intrusion-watch : {name} : {safe(error, 200)}", file=sys.stderr)
            failed.append(name)
    return current, failed, {row[0] for row in passwd}


def accepted(state, how, kind, detail, now):
    """Trace de ce qui rejoint la référence par un geste : dite à l'écran, gardée dans le rapport."""
    state["accepted"] = (state["accepted"] + [{"kind": kind, "when": int(now), "how": how, **detail}])[-MAX_ACCEPTED:]
    print(f"adopté ({how}) {kind} " + " ".join(f"{k}={safe(v, 200)}" for k, v in detail.items()))


def operator(cfg, state, current, accept, clear, now):
    """`clear` adopte ce qu'il efface, rien d'autre ; `accept` adopte ce qui est apparu depuis `--before`, même déjà
    signalé par la minuterie entre-temps. Rend les kinds refusés : illisibles (maintenant ou à `--before`), trop
    nombreux pour avoir été tous dits, ou sans `--before` récent."""
    refused, before = [], state["before"]
    opened = before and 0 <= now - before["at"] <= ROLE_WINDOW
    for name, kind in STATE_KINDS.items():
        wanted = accept in ("all", kind)
        if not (clear or wanted):
            continue
        if name not in current:
            refused.append(kind)
            continue
        items, findings = current[name], state["findings"][kind]
        if state["baseline"][name] is None:
            evaluate(cfg, state, name, items, now)  # aucune référence : l'état présent le devient
            continue
        if wanted and (not opened or name in before["failed"] or state["unrecorded"][kind]):
            refused.append(kind)
        elif wanted:
            for item in items:
                if item in findings and findings[item]["first"] <= before["at"]:
                    continue  # déjà là avant le rôle : pas à lui
                if item in findings or item not in state["baseline"][name]:
                    findings.pop(item, None)
                    adopt(state, name, item, now)
                    accepted(state, "accept", kind, items[item], now)
        if clear:
            for item, entry in findings.items():
                if item in items:
                    adopt(state, name, item, now)
                accepted(state, "clear", kind, entry["detail"], now)
            state["findings"][kind] = {}
    if clear:
        for item, entry in state["findings"][LOGIN_KIND].items():
            if item != "autres":
                adopt(state, "logins", item, now)
            accepted(state, "clear", LOGIN_KIND, entry["detail"], now)
        state["findings"][LOGIN_KIND] = {}
    return refused


def run(cfg, accept=None, clear=False, before=False, now=None):
    fixed = now is not None  # tests
    paths = cfg["paths"]
    os.makedirs(paths["state_dir"], mode=0o700, exist_ok=True)
    os.chmod(paths["state_dir"], 0o700)
    refused = []
    with os.fdopen(os.open(os.path.join(paths["state_dir"], "lock"), os.O_WRONLY | os.O_CREAT, 0o600), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        now = now if fixed else time.time()
        state = read_state(paths["state_dir"], now)
        current, failed, accounts = snapshot(cfg)
        if accept is None and not clear:
            read_sources(cfg, state, accounts, now)
            for name, items in current.items():
                evaluate(cfg, state, name, items, now)
            state["last_run"] = now if fixed else time.time()
            if not failed:
                state["last_success"] = state["last_run"]
            if before:
                state["before"] = {"at": now, "failed": failed}
        else:
            refused = operator(cfg, state, current, accept, clear, now)
        publish(cfg, state, now)
    if refused:
        raise SystemExit("intrusion-watch : non accepté (illisible, ou trop de changements) : " + ", ".join(refused))
    return state


def show_baseline(cfg):
    """La référence, telle qu'apprise : une machine déjà compromise y serait « normale », un humain la relit."""
    base = read_state(cfg["paths"]["state_dir"], time.time())["baseline"]
    for name in ("accounts", "privileges", "keys"):
        for item in base[name] or ["(non lu)"]:
            print(f"{name} {safe(item, 200)}")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="intrusion-watch")
    parser.add_argument("--config", default="/etc/fleet-intrusion/config.json")
    parser.add_argument("--accept", choices=KINDS + ("all",))
    parser.add_argument("--clear", action="store_true")
    parser.add_argument("--before", action="store_true")
    parser.add_argument("--check-config", action="store_true")
    parser.add_argument("--show-baseline", action="store_true")
    args = parser.parse_args(argv)
    cfg = load_config(args.config)
    if args.check_config:
        return
    if args.show_baseline:
        show_baseline(cfg)
        return
    run(cfg, args.accept, args.clear, args.before)


if __name__ == "__main__":
    main()
