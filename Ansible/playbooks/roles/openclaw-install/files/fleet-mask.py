#!/usr/bin/env python3
#
# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""Masque les adresses publiques et les noms de comptes des journaux avant que le modèle ne les lise.

    ssh … | fleet-mask.py CONFIG          (appelé par fleet-ssh, voir templates/fleet-ssh.j2)

CONFIG : {"names": {adresse: machine du parc}, "accounts": [comptes techniques propres au parc]}. Une machine du parc
apparaît sous son nom, une autre adresse publique en `[IP]` ; les adresses privées et de bouclage restent, elles servent
au diagnostic. Un journal est du texte libre : les adresses se reconnaissent à leur forme (un nom d'hôte reste), les noms
de comptes seulement dans les tournures connues de connexion, de session, de `sudo` et de gestion des comptes.
"""
import ipaddress
import json
import re
import sys
from pathlib import Path

# Comptes de service et noms que les robots essaient partout : ils ne désignent personne et le diagnostic en a besoin.
TECHNICAL = frozenset((
    "root admin administrator ubuntu debian user test guest oracle postgres mysql git deploy pi ftp www www-data nginx "
    "apache ansible support backup nobody daemon sshd messagebus docker srvc dev bitcoin openclaw openclaw-ro "
    "openclaw-fix dbbackup").split())

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\d{1,3}\.)")
# Une adresse IPv6 publique commence par un groupe 2xxx ou 3xxx (2000::/3) : ce repère tient même collée à un mot, suivie
# d'un port ou coupée par la passerelle. Les horodatages et les adresses MAC n'y répondent pas.
IPV6 = re.compile(r"(?<![0-9A-Za-z])(?<!::)[23][0-9A-Fa-f]{3}(?::[0-9A-Fa-f]*)+")

NAME = r"[A-Za-z0-9_](?:[A-Za-z0-9_.@$\\-]*[A-Za-z0-9_$\\-])?"
# Chaque motif : (ce qui précède, gardé)(le nom, masqué).
ACCOUNTS = [re.compile(pattern) for pattern in (
    # Un identifiant inconnu est tapé librement (parfois un mot de passe) : tout ce qui précède l'adresse est pris.
    r"(\b(?:[Ii]nvalid|[Ii]llegal|authenticating) user )(.+?)(?= from | \[[^\]]*\] port | [0-9a-fA-F.:]+ port |$)",
    # sshd et PAM
    rf"(\b(?:for|from) user )({NAME})",
    rf"(\b(?:Failed|Accepted) [\w/-]+ for )({NAME})(?= from )",
    rf"(\b(?:attempts exceeded for|PAM: [A-Za-z ]+? for|Authentication tried for) )({NAME})(?= from | with )",
    rf"(\bUser )({NAME})(?= (?:from \S+ )?not allowed\b)",
    rf"(\b(?:user|USER|ruser|logname|username|sasl_username|acct)=[\"'<]?)({NAME})",
    rf"(\b(?:user|role|account) [\"'])({NAME})(?=[\"'])",
    # sudo, su, cron, sessions
    rf"(\bsudo(?:\[\d+\])?:\s+)({NAME})(?= : )",
    rf"(\bsu(?:\[\d+\])?: \(to )({NAME})(?=\) )",
    rf"(\(to [^)]*\) )({NAME})(?= on )",
    rf"(\b(?:CRON|cron|crond|crontab)(?:\[\d+\])?: \()({NAME})(?=\) )",
    rf"(\b(?:LIST|RELOAD|REPLACE|DELETE|BEGIN EDIT|END EDIT) \()({NAME})(?=\))",
    rf"(\bcrontabs/)({NAME})",
    rf"(\b[Ss]ession \S+ of [Uu]ser )({NAME})",
    rf"(\bby \(?)({NAME})(?=\(uid=)",
    # gestion des comptes
    rf"(\bpassword(?: expiry| changed)? for [\"'\[]?)(?!compte\]|invalid user |illegal user )({NAME})",
    rf"(\b(?:new (?:user|group): |group added to \S+: )name=)({NAME})",
    rf"(\b(?:delete|remove|removed|lock|unlock|change|changed) (?:user|group) [\"']?)({NAME})",
    rf"(\b(?:for account|owned by|added by|removed by|changed by) [\"']?)({NAME})",
    rf"(\b(?:add|delete) ')({NAME})(?=' (?:to|from) )",
    rf"(\buser )({NAME})(?= added by )",
    # courrier, web, bases de données
    rf"(\b(?:from|to|orig_to)=<)({NAME})(?=>)",
    rf"((?:\]|\d) - )({NAME})(?= \[\d\d/)",
    rf"(\[\d+\] )({NAME})(?=@[\w-]+ (?:LOG|ERROR|FATAL|WARNING|DETAIL|STATEMENT):)",
    rf"(/home/)({NAME})",
)]


def masker(names: dict, extra: list):
    """La fonction qui masque une ligne."""
    kept = TECHNICAL | set(extra)

    def shown(found, text: str) -> str:
        if str(found) in names:
            return f"[{names[str(found)]}]"
        return "[IP]" if found.is_global else text

    def ipv4(match) -> str:
        try:
            found = ipaddress.ip_address(".".join(str(int(part)) for part in match[0].split(".")))
        except ValueError:
            return match[0]
        return shown(found, match[0])

    def ipv6(match) -> str:
        text = match[0]
        tail = ":" if text.endswith(":") and not text.endswith("::") else ""
        core = text[:len(text) - len(tail)]
        try:
            found = ipaddress.ip_address(core)
        except ValueError:
            # Port collé ou adresse coupée : illisible, mais son préfixe désigne toujours quelqu'un.
            return f"[IP]{tail}" if "::" in core or core.count(":") >= 4 else text
        return shown(found, core) + tail

    def account(match) -> str:
        name = match[2]
        return match[0] if name in kept or name.startswith("systemd-") else f"{match[1]}[compte]"

    def mask(line: str) -> str:
        line = IPV4.sub(ipv4, IPV6.sub(ipv6, line))
        for pattern in ACCOUNTS:
            line = pattern.sub(account, line)
        return line

    return mask


def main() -> int:
    conf = json.loads(Path(sys.argv[1]).read_text())
    mask = masker(conf["names"], conf["accounts"])
    sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    for line in sys.stdin:
        sys.stdout.write(mask(line.rstrip("\n")) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
