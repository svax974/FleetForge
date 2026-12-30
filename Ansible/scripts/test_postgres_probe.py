"""Sonde PostgreSQL : un collecteur lent ne doit jamais faire passer la base pour morte.

Constat du 30/12/2026 (timescale2) : dix `docker exec psql` successifs prenaient 7,5 à
9 s, au-delà du délai de scrape des hôtes suivis de près (8 s). Jusqu'à 31 % des relevés
échouaient, et `TimescaleServerDown` (qui arme la bascule) lit ces relevés.

Un faux `docker` tient lieu de base : aucune connexion.

    python3 -I scripts/test_postgres_probe.py
"""

import os
import re
import stat
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROLES = os.path.join(ROOT, "playbooks", "roles")
COLLECTOR = os.path.join(ROLES, "svcprobe-install", "files", "collectors", "postgres-metrics.sh")
CHECK = os.path.join(ROLES, "timescaledb-monitoring", "templates", "check.json.j2")
PROMETHEUS_DEFAULTS = os.path.join(ROLES, "prometheus-install", "defaults", "main.yml")

# `docker` factice : journalise chaque appel, avale les requêtes, rend des lignes de psql.
FAKE_DOCKER = """#!/bin/sh
echo call >> "$CALLS"
cat > "$QUERIES"
printf '%s\\n' 'database_size_bytes|42' 'replication_replay_lag_bytes|' 'unknown_line|7' 'is_replica|0'
exit "${FAKE_RC:-0}"
"""


def run_collector(rc=0):
    with tempfile.TemporaryDirectory() as folder:
        fake = os.path.join(folder, "docker")
        with open(fake, "w", encoding="utf-8") as handle:
            handle.write(FAKE_DOCKER)
        os.chmod(fake, stat.S_IRWXU)
        calls, queries = os.path.join(folder, "calls"), os.path.join(folder, "queries")
        env = {"PATH": f"{folder}:{os.environ['PATH']}", "CALLS": calls, "QUERIES": queries, "FAKE_RC": str(rc)}
        result = subprocess.run(["bash", COLLECTOR, "box", "user", "db", "pg"],
                                env=env, capture_output=True, text=True, timeout=30)
        with open(calls, encoding="utf-8") as handle:
            count = len(handle.readlines())
        with open(queries, encoding="utf-8") as handle:
            return result, count, handle.read()


class Collector(unittest.TestCase):
    def test_one_psql_session_for_every_query(self):
        _, count, queries = run_collector()
        self.assertEqual(count, 1)
        self.assertGreater(queries.count("SELECT "), 10)

    def test_only_known_metrics_with_a_value_are_emitted(self):
        result, _, _ = run_collector()
        samples = [line for line in result.stdout.splitlines() if not line.startswith("#")]
        self.assertEqual(samples, ["pg_database_size_bytes 42", "pg_is_replica 0"])
        self.assertIn("# TYPE pg_is_replica gauge", result.stdout)

    def test_a_failing_session_is_not_a_probe_error(self):
        result, _, _ = run_collector(rc=2)
        self.assertEqual(result.returncode, 0)


class ProbeBudget(unittest.TestCase):
    def test_slow_collection_gives_up_before_the_fast_scrape_does(self):
        with open(PROMETHEUS_DEFAULTS, encoding="utf-8") as handle:
            scrape = int(re.search(r'prometheus_fast_scrape_timeout: "(\d+)s"', handle.read()).group(1))
        with open(CHECK, encoding="utf-8") as handle:
            check = handle.read()
        metrics = int(re.search(r'"metrics_timeout": (\d+)', check).group(1))
        tls = int(re.search(r'"timeout": (\d+)', check).group(1))
        self.assertLess(metrics + tls, scrape)


if __name__ == "__main__":
    unittest.main()
