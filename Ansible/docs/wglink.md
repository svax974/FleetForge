# Liens WireGuard point à point (famille `wglink`)

Last verified against source: 2026-12-31 (wireguard-tools, `wg-quick(8)` et `wg(8)` des dépôts Debian/Ubuntu).

Chiffre un protocole SANS TLS entre deux machines du parc, au lieu de le laisser circuler en clair sur Internet
derrière un simple filtre d'adresse. Premier usage : le RPC Bitcoin Core (HTTP basique) et le P2P que NBXplorer
(BTCPay prod, `btcpay1`) ouvre vers `rpcbtc2`.

Playbooks : `deploy-wglink.yml`, `remove-wglink.yml`, `purge-wglink.yml` ; `update-ufw-all.yml` rejoue le pare-feu.
Rôles : `wglink-install` (+ `tasks/links.yml`, partagé), `-security`, `-monitoring`, `-remove`, `-purge`.

## Déclaration

Un lien concerne deux machines : il se déclare UNE fois, au niveau du parc (`group_vars/<parc>.yml`), et chaque
extrémité (entrée CANONIQUE de la machine) figure dans le groupe d'inventaire `wglink_hosts`, famille `wglink` dans
ses `ansible_roles`.

    wglink_links:
      - name: btcpay-node            # interface wg-btcpay-node (nom ≤ 12 caractères)
        port: 51820                  # UDP, les deux côtés ; registre des ports (CLAUDE.local.md)
        peers:
          - { host: btcpay1, address: 10.77.0.1 }
          - { host: rpcbtc2, address: 10.77.0.2 }

Second lien, `brk-etl` : `papangmetrics1` (10.77.1.1, ETL + API PapangMetrics) ↔ `rpcbtc2` (10.77.1.2, UDP 51821). Il porte
l'API HTTP de BRK (3110, sans TLS ni authentification) lue par l'ETL : `pm_brk_url` (group_vars) vise 10.77.1.2, et
`brk-security` n'ouvre 3110 qu'aux adresses de `brk_allowed_clients` (entrée `brk2`, ici 10.77.1.1), avant le refus général.
`rpcbtc2` portant les deux liens, `deploy-wglink.yml` se joue sur les TROIS machines (`btcpay1:rpcbtc2:papangmetrics1`).

Extrémité joignable = `ansible_host` de l'entrée. Adresses de tunnel en /32, une route par pair (`AllowedIPs`) :
aucun routage au-delà des deux machines, pas d'IP forwarding.

## Ce que fait le déploiement

1. `host-preflight` ;
2. `wglink-security` : ufw `allow from <IP publique du pair> proto udp port <port>`, commentaire `wglink <nom>` ;
   règles de ce commentaire qui ne sont plus voulues retirées (jamais `ufw reset`) ;
3. `wglink-install` : `wireguard-tools`, clé privée générée SUR la machine (`/etc/wireguard/wg-<nom>.key`, 0600
   root, jamais régénérée, jamais au coffre ni sur le poste), clé publique lue en fait Ansible et reprise par la
   configuration du pair (`/etc/wireguard/wg-<nom>.conf`, 0600, clé privée chargée par `PostUp`, keepalive 25 s),
   `wg-quick@wg-<nom>` activé, puis **ping à travers le tunnel** — la configuration posée ne prouve pas le chemin
   (UDP filtré chez un hébergeur, clé périmée de l'autre côté). Un lien retiré de `wglink_links` est arrêté et sa
   configuration supprimée (clé conservée) ; une interface WireGuard posée à la main (sans le marqueur
   `# managed-by: wglink-install`) n'est jamais touchée ;
4. `wglink-monitoring` : sonde svcprobe `wglink-<nom>` (up = dernière poignée de main de moins de
   `wglink_handshake_max_age` = 300 s → alerte générique `ServiceDown`), séries `wglink_handshake_age_seconds`,
   `wglink_rx_bytes`, `wglink_tx_bytes` (label `wglink`). Ni clé ni adresse de pair exportée.

Les DEUX extrémités d'un lien doivent être dans le même run (`--limit btcpay1:rpcbtc2`) : la configuration de l'une
porte la clé publique de l'autre. Le rôle le vérifie et s'arrête avec ce message sinon.

Les services joints À TRAVERS le tunnel s'ouvrent dans leur PROPRE rôle `-security`, depuis l'adresse de tunnel du
client. BTCPay : `btcpay_node_address` (10.77.0.2, adresse du nœud vue de BTCPay) et `btcpay_node_client_address`
(10.77.0.1, source autorisée par `rpcbtc-setup` et `rpcbtc-security` : `rpcallowip`, `whitelist`, ufw 13687/8333) sur l'entrée `btcpay`.
Le RPC de `rpcbtc2` écoute déjà sur toutes les interfaces (`rpcbind=0.0.0.0`), l'interface du tunnel comprise ; les
conteneurs de BTCPay sortent par l'interface du tunnel avec l'adresse 10.77.0.1 (MASQUERADE de Docker).

## Ordre avec BTCPay

1. `./play.sh papanglabs setup-server.yml --limit btcpay1` (machine neuve), Docker ;
2. `./play.sh papanglabs deploy-wglink.yml` — le lien doit répondre (ping) ;
3. `./play.sh papanglabs deploy-btcpay.yml` (Ansible/docs/btcpay.md).

## Proxies → origines (`proxy_upstream`)

Le proxy termine le TLS puis parle HTTP à l'origine : entre deux hébergeurs, sessions et mots de passe y passent en clair.
Un lien dont une extrémité est un proxy et l'autre une origine porte ce trafic quand il est marqué `proxy_upstream: true` :
`proxy_origin_addresses` (rôle `proxy-update`) donne alors aux vhosts l'adresse de tunnel au lieu de l'adresse publique.
Un lien par couple proxy/origine, un port UDP par lien. Un vhost y a droit s'il lit
`(proxy_origin_addresses | default({}))[h] | default(hostvars[h].ansible_host)` (papanglabs : `back-prod`,
`backindicators-prod`, `btcpay`, `fleetforge`). Quand le vhost lit une autre entrée que l'hôte du lien, le lien la nomme :
`proxy_upstream_entry: btcpay` pour un lien vers `btcpay1`.

1. Déclarer les liens (`proxy_upstream: false`), les deux machines dans `wglink_hosts`, puis
   `./play.sh papanglabs deploy-wglink.yml --limit proxy1:proxy2:back1-prod:back2-prod` : chaque lien doit répondre.
2. Ouvrir l'adresse de tunnel des proxies sur l'origine (`sources: "{{ proxy_source_addresses }}"` dans ses
   `docker_ports_rules`), puis `./play.sh papanglabs update-ufw-all.yml --limit back1-prod:back2-prod`. L'application doit
   approuver ces adresses comme proxies (`TRUST_PROXY` : `uniquelocal` les couvre), sinon toutes les requêtes paraîtront
   venir du proxy.
3. Passer `proxy_upstream: true`, un proxy à la fois, puis `./play.sh papanglabs update-proxy.yml --limit proxy1`. Le
   contrôle `origin-tunnel-check.yml` refuse AVANT de toucher à nginx si l'origine ne répond pas par le tunnel.

Pas de repli automatique sur l'adresse publique : il remettrait le trafic en clair sans que personne ne le voie. Un lien
tombé fait écarter l'origine par nginx (`max_fails`), l'autre prend le relais, et `ServiceDown` sonne sur le lien. Retour
arrière : `proxy_upstream: false` et `update-proxy.yml`.

## Machine reconstruite, rotation de clé

Une machine réinstallée génère une nouvelle clé : rejouer `deploy-wglink.yml` sur les DEUX extrémités. Rotation
volontaire : `purge-wglink.yml --limit <machine>:<pair> -e wglink_purge_confirm=yes` puis `deploy-wglink.yml`
(coupure le temps des deux plays).

## Situations à surveiller (validation par l'usage)

| Situation | Signal qui la valide |
|---|---|
| Premier déploiement | tâche « Reach the peer through each tunnel » verte ; `service_up{service="wglink-btcpay-node"} 1` sur les deux machines |
| NBXplorer passe par le tunnel | `btcpay_synchronized{btcpay_instance="prod"} 1` et `wglink_rx_bytes` qui croît côté rpcbtc2 |
| Coupure du lien (UDP filtré, pair arrêté) | `ServiceDown` sur `wglink-btcpay-node`, puis `BTCPayNotSynchronized` |
| Pair déplacé (nouvelle IP) | `update-ufw-all.yml` retire l'ancienne règle `wglink btcpay-node` (compte des règles retirées dans le rapport) |
