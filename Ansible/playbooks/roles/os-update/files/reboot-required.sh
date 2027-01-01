#!/bin/bash
# `yes` ou `no`, dernière ligne : le témoin du système, ou un noyau installé plus récent que celui qui tourne, même variante
# (Debian n'écrit pas toujours le témoin).
set -u
flavour() { printf '%s' "$1" | sed -E 's/^[^-]*(-[0-9]+)?//'; }
running=$(uname -r)
newest=$({ echo "$running"; for f in /boot/vmlinuz-*; do v=${f#/boot/vmlinuz-}; [ "$(flavour "$v")" = "$(flavour "$running")" ] && echo "$v"; done; } | sort -V | tail -1)
if [ -e /var/run/reboot-required ] || [ "$newest" != "$running" ]; then echo yes; else echo no; fi
