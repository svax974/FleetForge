#!/usr/bin/env bash
# Collecteur PostgreSQL pour svcprobe — déployé par `svcprobe-install`.
#
# Partagé par tous les rôles `-monitoring` d'une base PostgreSQL
# (timescaledb, db, dbfront) : le même code recopié dans trois rôles serait
# corrigé dans un seul le jour où il faudra le corriger.
#
# Usage : postgres-metrics.sh <conteneur> <utilisateur> <base> <préfixe>
#
# N'est appelé que si la sonde principale du service est passée (voir
# svcprobe.py) : inutile de prévoir le cas d'une base arrêtée.
set -uo pipefail

CONTAINER="${1:?conteneur manquant}"
USER="${2:?utilisateur manquant}"
DB="${3:?base manquante}"
PREFIX="${4:?préfixe manquant}"

# UNE seule session psql pour toutes les requêtes. Chaque `docker exec psql` coûte
# 0,35 à 0,9 s avant même la requête : dix d'affilée faisaient 7,5 à 9 s sur la base
# primaire (30/12/2026), au-delà du délai de scrape des hôtes suivis de près (8 s).
# La sonde passait pour muette, et `TimescaleServerDown` pouvait croire la base morte.
#
# Sans ON_ERROR_STOP : une requête en échec n'empêche pas les suivantes.
queries() {
  cat <<'SQL'
SELECT 'database_size_bytes', pg_database_size(current_database());
SELECT 'connections', count(*) FROM pg_stat_activity WHERE datname = current_database();
SELECT 'max_connections', current_setting('max_connections');
SELECT 'deadlocks', deadlocks FROM pg_stat_database WHERE datname = current_database();
SELECT 'longest_transaction_seconds', COALESCE(EXTRACT(EPOCH FROM max(now() - xact_start)), 0)::bigint FROM pg_stat_activity WHERE state <> 'idle' AND xact_start IS NOT NULL;
SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'timescaledb') AS has_ts, pg_is_in_recovery() AS is_replica \gset
-- TimescaleDB : silencieux si l'extension est absente (bases PostgreSQL ordinaires).
\if :has_ts
SELECT 'chunks_total', count(*) FROM timescaledb_information.chunks;
SELECT 'chunks_compressed', count(*) FROM timescaledb_information.chunks WHERE is_compressed;
\endif
\if :is_replica
-- 0 quand tout ce qui a été reçu est rejoué : sans cela, le délai depuis la dernière transaction rejouée croît
-- sur un primaire inactif alors que rien n'est en retard.
SELECT 'replication_lag_seconds', CASE WHEN pg_last_wal_receive_lsn() = pg_last_wal_replay_lsn() THEN 0 ELSE COALESCE(EXTRACT(EPOCH FROM now() - pg_last_xact_replay_timestamp()), 0)::bigint END;
SELECT 'replication_receiver_up', count(*) FROM pg_stat_wal_receiver WHERE status = 'streaming';
SELECT 'is_replica', 1;
\else
SELECT 'is_replica', 0;
SELECT 'inactive_replication_slots', count(*) FROM pg_replication_slots WHERE NOT active;
SELECT 'replication_connected_replicas', count(*) FROM pg_stat_replication WHERE state = 'streaming';
-- En octets de WAL, pas en secondes : fiable même sans écriture. NULL (rien d'émis) sans aucun réplica.
SELECT 'replication_replay_lag_bytes', max(pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn))::bigint FROM pg_stat_replication;
SELECT 'replication_slot_retained_bytes', max(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn))::bigint FROM pg_replication_slots WHERE restart_lsn IS NOT NULL;
\endif
SQL
}

help_of() {
  case "$1" in
    database_size_bytes) echo "Taille de la base." ;;
    connections) echo "Connexions ouvertes sur la base." ;;
    # Le rapport connexions/plafond est la panne qui arrive sans prévenir : la base
    # répond parfaitement jusqu'au moment où elle refuse toute nouvelle connexion.
    max_connections) echo "Plafond de connexions du moteur." ;;
    deadlocks) echo "Interblocages depuis la dernière remise à zéro des compteurs." ;;
    # Une transaction ouverte depuis des heures empêche le VACUUM et fait gonfler la base.
    longest_transaction_seconds) echo "Durée de la plus ancienne transaction en cours." ;;
    chunks_total) echo "Chunks des hypertables." ;;
    chunks_compressed) echo "Chunks compressés." ;;
    replication_lag_seconds) echo "Retard de rejeu du réplica." ;;
    replication_receiver_up) echo "1 si le réplica reçoit le flux de réplication du primaire." ;;
    is_replica) echo "1 si l'instance est un réplica." ;;
    # Un slot inactif retient les WAL indéfiniment et finit par remplir le disque du maître.
    inactive_replication_slots) echo "Slots de réplication inactifs (rétention de WAL)." ;;
    replication_connected_replicas) echo "Réplicas connectés en streaming." ;;
    replication_replay_lag_bytes) echo "Octets de WAL produits que le réplica le plus en retard n'a pas encore rejoués." ;;
    # Le plafond max_slot_wal_keep_size invalide le slot : le voir monter permet d'agir avant.
    replication_slot_retained_bytes) echo "Octets de WAL retenus par le slot de réplication le plus en retard." ;;
  esac
}

# Une valeur vide signifie que la requête a échoué (ou NULL) : on n'émet RIEN plutôt
# qu'un zéro, qui serait une donnée fausse et ferait sonner une alerte sur le service
# pour une panne du collecteur.
queries \
  | docker exec -i "${CONTAINER}" psql -X -q -U "${USER}" -d "${DB}" -tA 2>/dev/null \
  | while IFS='|' read -r name value; do
      help="$(help_of "${name}")"
      [ -n "${value}" ] && [ -n "${help}" ] || continue
      metric="${PREFIX}_${name}"
      printf '# HELP %s %s\n# TYPE %s gauge\n%s %s\n' "${metric}" "${help}" "${metric}" "${metric}" "${value}"
    done
exit 0
