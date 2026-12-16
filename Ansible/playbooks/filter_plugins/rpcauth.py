# FleetForge
#
# Copyright © 2025 Stéphane VAXELAIRE
# SPDX-License-Identifier: MIT — see LICENSE
#
"""Ansible filter `rpcauth`: the value of a Bitcoin Core `rpcauth=` line, standard library only.

    {{ password | rpcauth('nbxplorer_prod') }}   ->  nbxplorer_prod:<salt>$<hmac>

Same format as Bitcoin Core's `share/rpcauth/rpcauth.py`: `<user>:<salt>$<hex HMAC-SHA256(key=salt, msg=password)>`,
which bitcoind checks with the salt as the HMAC key.

The salt is DERIVED (first 32 hex digits of SHA-256 over "rpcauth-salt:<user>:<password>") instead of random, so the
line is the same on every run: a random salt would rewrite bitcoin.conf, hence ask for a bitcoind restart, at every
deployment. The salt is published in bitcoin.conf anyway, and checking a password guess against the derived salt costs
exactly what checking it against the HMAC costs, so nothing is lost; a password change still changes the line.

Refuses (AnsibleFilterError) an empty password, or a user name bitcoind would split or misread (`:` separates the
user from the hash, a line break would end the config line).
"""
import hashlib
import hmac
import re

from ansible.errors import AnsibleFilterError

_USER = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")


def rpcauth(password, user):
    if not isinstance(user, str) or not _USER.match(user):
        raise AnsibleFilterError("rpcauth: user must be 1-64 characters among A-Z a-z 0-9 _ . -")
    if not isinstance(password, str) or not password or "\n" in password or "\r" in password:
        raise AnsibleFilterError("rpcauth: password must be a non-empty single-line string")
    salt = hashlib.sha256(f"rpcauth-salt:{user}:{password}".encode()).hexdigest()[:32]
    digest = hmac.new(salt.encode(), password.encode(), hashlib.sha256).hexdigest()
    return f"{user}:{salt}${digest}"


class FilterModule:
    def filters(self):
        return {"rpcauth": rpcauth}
