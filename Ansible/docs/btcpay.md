# BTCPay Server (famille `btcpay`)

Last verified against source: 2026-12-16 (btcpayserver-docker `7c1e41248314e0cd12693e4821d261e13a80ddcf`,
ACINQ/phoenixd `master`, btcpayserver `master`).

Deux instances BTCPay Server **isolées** sur UNE machine dédiée (`btcpay1`, 8 vCPU, 16 Go, ~150 Go SSD), parc
papanglabs :

| Entrée | Instance | Réseau | Nœud Bitcoin | Lightning | Port | Nom public |
|---|---|---|---|---|---|---|
| `btcpay` | `prod` | mainnet | **externe** `rpcbtc2` (NBXplorer en RPC + P2P) | phoenixd | 23000 | `btcpay.{{ domain_name }}` |
| `btcpay-test` | `test` | signet | **embarqué**, élagué (`opt-save-storage-xxs`, ~5 Go) | aucun | 23001 | `btcpay-test.{{ domain_name }}` |

Playbooks : `deploy-btcpay.yml`, `remove-btcpay.yml`, `purge-btcpay.yml` ; sauvegardes par `deploy-backup.yml`.
Rôles : `btcpay-install`, `-security`, `-monitoring`, `-remove`, `-purge`, `btcpay-backup-install`/`-remove`/`-purge`,
plus `rpcbtc-setup/tasks/btcpay.yml` et `rpcbtc-security/tasks/btcpay.yml` côté nœud.

## Pourquoi pas `btcpay-setup.sh`

L'installeur amont suppose UNE instance par machine (vérifié dans les sources, commit ci-dessus) :

- `btcpay-setup.sh` écrit un état global (`/etc/profile.d/btcpay-env.sh`, `/etc/systemd/system/btcpayserver.service`,
  liens `/usr/local/bin/btcpay-*.sh`, clé SSH root `btcpay_setup_ssh`) et arrête la composition « précédente »
  (`OLD_BTCPAY_DOCKER_COMPOSE`) : une seconde installation démonterait la première ;
- `helpers.sh` (`btcpay_up`) lance `docker-compose -f … up` **sans nom de projet** : chaque clone est le projet
  `generated`, donc volumes `generated_*` PARTAGÉS (même PostgreSQL) ;
- tous les fragments figent `container_name` (`generated_btcpayserver_1`, `btcpayserver_bitcoind`, `phoenixd`…) ;
- `NBITCOIN_NETWORK` n'accepte que `mainnet|signet|testnet|regtest` : **testnet4 n'est pas pris en charge**.

Chemin retenu, documenté par l'amont (`docs/customization.md`, « Generate Without Installing ») : pour chaque
instance, un clone épinglé sous `/opt/btcpay/<instance>/btcpayserver-docker`, `./build.sh` (générateur officiel, image
Docker) produit `Generated/docker-compose.generated.yml`, puis Docker Compose est piloté directement :

    docker compose -p btcpay-<instance> --project-directory …/Generated --env-file /opt/btcpay/<instance>/runtime.env \
      -f …/Generated/docker-compose.generated.yml -f /opt/btcpay/<instance>/compose.override.yml <commande>

enveloppé dans le lanceur `/usr/local/sbin/btcpay-<instance>` (`btcpay-prod ps`, `btcpay-test logs -f nbxplorer`).
`compose.override.yml` retire chaque `container_name` (`!reset null`, Compose ≥ 2.24.4, vérifié). Aucun fichier amont
n'est modifié, aucune sortie générée n'est retouchée.

Contrepartie : les scripts d'exploitation amont (`btcpay-update.sh`, `btcpay-fragments`, `phoenix-cli.sh`,
`btcpay-backup.sh`, `btcpay-restart.sh`) ne sont PAS utilisables — ils visent les noms figés. Remplacés par : le
lanceur, la mise à jour par Ansible (`btcpay_docker_ref`), `btcpay-backup-install`. Le fragment `btcpay-host` (clé SSH
root montée dans le conteneur, pour ces scripts) est exclu.

Alternatives écartées (à reconsidérer si une mise à jour amont casse ce chemin) : préprod dans un conteneur système
Incus avec son propre dockerd et `btcpay-setup.sh` intact (isolation plus forte, une couche de plus à exploiter) ;
préprod sur un petit VPS séparé (le plus simple, un coût mensuel de plus) ; Docker rootless par instance.

## Isolation entre les deux instances

| Ressource | Prod | Préprod |
|---|---|---|
| Projet Compose (conteneurs, réseau `<projet>_default`, volumes `<projet>_*`) | `btcpay-prod` | `btcpay-test` |
| PostgreSQL | volume `btcpay-prod_postgres_datadir` | volume `btcpay-test_postgres_datadir` |
| Répertoire | `/opt/btcpay/prod` | `/opt/btcpay/test` |
| Secrets générés (`secrets/`, mot de passe phoenixd) | dans son clone | dans son clone |
| Port publié (`NOREVERSEPROXY_HTTP_PORT` → 49392) | 23000 | 23001 |
| Compte RPC sur le nœud | `nbxplorer_prod` (rpcauth) | — (bitcoind embarqué) |
| Sauvegarde | `btcpay-prod` | `btcpay-test` |
| Sonde / métriques | `btcpay-prod`, `btcpay_instance="prod"` | `btcpay-test`, `btcpay_instance="test"` |

Partagés par construction : le noyau, dockerd, le disque et la mémoire de la machine, svcprobe (un collecteur par
instance). Le rôle refuse deux entrées de la même machine avec le même `btcpay_instance` ou le même `app_port`, et
vérifie après rendu qu'aucun `container_name` ne subsiste.

## Prod : nœud externe `rpcbtc2`

Fragment `bitcoin.custom` (modèle « Use an Existing Bitcoin Core Node » de `docs/customization.md`), fragments
`bitcoin;bitcoincore` exclus. Valeurs dans `runtime.env` (0600 root), jamais dans le fichier généré :
`NBXPLORER_BTCRPCURL=http://<rpcbtc2>:13687/`, `NBXPLORER_BTCRPCUSER=nbxplorer_prod`, mot de passe au coffre du parc
(`btcpay_prod_nbxplorer_rpc_password`, tiré par `deploy-btcpay.yml`), `NBXPLORER_BTCNODEENDPOINT=<rpcbtc2>:8333`.
phoenixd n'a pas besoin de bitcoind (backend de chaîne d'ACINQ) : le cas « nœud externe + Lightning » n'est pas celui
que la doc amont réserve aux implémentations Lightning embarquées qui, elles, lisent le bitcoind local.

Côté `rpcbtc2`, **fermé par défaut** (`rpcbtc_btcpay_access: true` dans son entrée pour ouvrir), additif :

- `bitcoin.conf` : bloc balisé `# BEGIN/END btcpay` en tête, `rpcauth=nbxplorer_prod:<sel>$<hmac>` (filtre
  `rpcauth`, sel déterministe → rejeu sans changement), `rpcallowip=<btcpay1>/32`,
  `whitelist=noban,relay,mempool,download@<btcpay1>/32` ; aucune autre ligne touchée ;
- ufw : `allow from <btcpay1> to any port 13687` et `8333`, commentaire `btcpay-nbxplorer …`, les règles de ce
  commentaire dont la source n'est plus voulue sont retirées ;
- **bitcoind n'est pas redémarré** sans `-e rpcbtc_btcpay_restart=true` (le redémarrage coupe BRK, l'ETL PapangMetrics
  et esplora quelques minutes). NBXplorer réessaie seul. Le rôle redémarre si le bloc vient de changer OU si
  `bitcoin.conf` est plus récent que le bitcoind en cours (bloc posé par un run antérieur) ; sinon il ne fait rien.

RPC Bitcoin Core = HTTP basique sans TLS : il passe par le lien WireGuard `btcpay-node` (famille `wglink`,
[wglink.md](wglink.md)), déclaré sur l'entrée `btcpay` par `btcpay_node_address: 10.77.0.2` (nœud vu de BTCPay) et
`btcpay_node_client_address: 10.77.0.1` (source autorisée côté nœud). Sans ces deux variables, repli sur les adresses
publiques : l'identifiant `nbxplorer_prod` circulerait alors en clair (filtré par ufw à la seule adresse de BTCPay).

## Premier déploiement — ordre

1. Inventaire papanglabs : bloc BTCPay décommenté le 2026-12-16 (`btcpay1` 75.119.133.94, `btcpay`, `btcpay-test`,
   `backup-btcpay` = timescale1, `wglink_hosts`, `rpcbtc_btcpay_access: true` sur `rpcbtc2`) ; lien
   `playbooks/host_vars/btcpay1.yml` → `.private/playbooks/host_vars/btcpay1.yml`. `./play.sh papanglabs
   setup-server.yml --limit btcpay1` (le nom de la MACHINE : `--limit btcpay` nomme la machine d'après l'instance
   prod ; Docker est posé par le bootstrap ; root joignable seulement par mot de passe → `initial_ssh_pass`, la
   bascule est automatique et le run revient à la clé pour `srvc`), puis le lien WireGuard
   (`./play.sh papanglabs deploy-wglink.yml`, [wglink.md](wglink.md)).
2. Certificat : rien à faire — les proxies portent le wildcard `*.papanglabs.com` (rôle `cert-install`, DNS-01 ;
   vérifié le 2026-12-16 sur proxy1 et proxy2), qui couvre `btcpay` et `btcpay-test`. Les CNAME de ces deux noms vers
   `proxy.papanglabs.com` sont publiés par `deploy-btcpay.yml` lui-même (`cloudflare-dns-update`, `cnames`).
3. `group_vars/papanglabs.yml` : `btcpay` est dans `prom_alert_groups`, `backup_encrypt_recipient` = la clé PUBLIQUE age
   de l'opérateur (la même que web3c ; Ansible/README.md « Clé de l'opérateur ») — fait le 2026-12-16.
4. `rpcbtc2` : `rpcbtc_btcpay_access: true` (fait).
5. `./play.sh papanglabs deploy-btcpay.yml` — tire le mot de passe RPC (COMMITTER `group_vars/papanglabs.yml` dans le
   dépôt privé ensuite), pose l'accès au nœud, DOCKER-USER, les deux instances, le vhost, la supervision, les alertes.
6. À l'heure choisie : `./play.sh papanglabs deploy-btcpay.yml --tags node-access -e rpcbtc_btcpay_restart=true`
   (active le compte RPC). La prod reste « non synchronisée » jusque-là.
7. `./play.sh papanglabs deploy-backup.yml` — première sauvegarde exécutée à l'installation.

## Gestes manuels (aucune automatisation possible)

- **Administrateur** : tant que l'entrée est `access_mode: private`, ouvrir `https://btcpay.papanglabs.com` (VPN ou
  whitelist), créer le compte (le PREMIER inscrit devient administrateur du serveur), puis Server Settings → Policies :
  désactiver l'inscription. Seulement ensuite `access_mode: public` et `deploy-btcpay.yml --tags proxy-conf`. Idem
  préprod (qui reste privée).
- **Trésorerie multisig P2WSH** : Store → Wallets → Bitcoin → « Connect an existing wallet » → saisir le descripteur ou
  les xpubs des cosignataires (multisig natif segwit). Portefeuille d'OBSERVATION : aucune clé privée sur le serveur,
  pas de « hot wallet ». Vérifier la première adresse reçue contre le portefeuille des cosignataires.
- **Graine phoenixd** (prod) : la relever HORS LIGNE dès le premier démarrage —
  `sudo btcpay-prod exec phoenixd cat /phoenix/.phoenix/seed.dat` (12 mots) — puis vérifier qu'une archive de
  sauvegarde la contient (restauration à blanc). phoenixd ouvre ses canaux chez ACINQ (LSP) : premier paiement entrant
  avec frais d'ouverture.
- **Store, wallet, clé API Greenfield, webhook et réglages de l'application** : guide de l'admin de l'application
  (module `commerce` de vx-private, `react/commerce/docs/setup/btcpay.fr.md`, affiché dans l'admin, section
  BTCPay Server). Préprod sans Lightning : montant minimum on-chain à 0 dans l'admin du site de préprod.

## Supervision

- `ServiceDown` (groupe `services`) : sonde `btcpay-<instance>` = `/api/v1/health` (200) ; sondes secondaires par
  conteneur (`service_check_up`).
- Groupe `btcpay` : `BTCPayNotSynchronized` (`btcpay_synchronized == 0` 30 min), `BTCPayLightningDown`
  (`btcpay_lightning_up == 0` 15 min). Aucun solde ni montant n'est exporté.
- Sauvegardes : `BackupStale`/`BackupFailed` sur `backup="btcpay-<instance>"` (ajouter les deux noms à
  `prom_alert_backup_max_age_hours` si le parc le renseigne par sauvegarde).
- Contrôle : `count(btcpay_synchronized{job="svcprobe"})` = 2 ; depuis une machine non autorisée,
  `nc -zv -w5 <btcpay1> 23000` échoue ; sur la machine `iptables -S DOCKER-USER | grep ctorigdstport` montre un DROP
  par port.

## Situations à surveiller (validation par l'usage)

| Situation | Signal qui la valide |
|---|---|
| Premier démarrage prod, avant redémarrage de bitcoind | `BTCPayNotSynchronized` attendue, puis `btcpay_synchronized{btcpay_instance="prod"} 1` après `-e rpcbtc_btcpay_restart=true` |
| Synchro initiale du signet embarqué | `btcpay_synchronized{btcpay_instance="test"}` passe à 1 (quelques heures) |
| Première sauvegarde | `backup_last_status{backup="btcpay-prod"} 1`, archive `.tar.gz.age` listée par `backup-gate list` |
| Restauration à blanc de la graine | archive déchiffrée contenant `phoenixd/seed.dat` identique au relevé papier |
| Proxy remplacé | `update-ufw-all.yml` repose DOCKER-USER sur `btcpay1` ; sinon 502 sur les deux noms |
| Mise à jour amont (`btcpay_docker_ref`) | le rôle échoue si un `container_name` survit ou si la pile diffère de l'inventaire |

## Mise à jour

Changer `btcpay_docker_ref` (commit de `btcpayserver/btcpayserver-docker`), relire le diff amont des fragments
utilisés, déployer d'abord la préprod (`--limit btcpay-test:btcpay1:proxies`), puis la prod.

## Retrait

`remove-btcpay.yml` conserve tout (volumes, graine). `purge-btcpay.yml --limit <entrée> -e btcpay_purge_confirm=yes`
(+ `-e btcpay_purge_funds_checked=yes` pour phoenixd) supprime les données. Puis retirer l'entrée d'inventaire, sa
règle `docker_ports_rules`, et `deploy-btcpay.yml --tags node-access` (le bloc et les règles ufw du nœud se retirent).
