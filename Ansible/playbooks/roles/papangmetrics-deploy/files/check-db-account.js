// Compte des services PapangMetrics : il se connecte, lit et écrit les lignes, et n'est pas superutilisateur.
// Mot de passe sur l'entrée standard. CHECK_TABLES (compte de l'ETL) : ces tables-là exactement, aucun droit sur les autres (comptes clients, clés d'API).
const { Client } = require('pg');
const { readFileSync } = require('fs');

const ca = process.env.CHECK_CA;
const client = new Client({ password: readFileSync(0, 'utf8').trim(), ssl: ca ? { ca: readFileSync(ca).toString() } : undefined, connectionTimeoutMillis: 10000 });
const only = (process.env.CHECK_TABLES || '').split(',').filter(Boolean);
const rights = ['SELECT', 'INSERT', 'UPDATE', 'DELETE'].map((right) => `has_table_privilege(t.oid, '${right}')`);
const expected = only.length ? `CASE WHEN t.relname = ANY($1) THEN ${rights.join(' AND ')} ELSE NOT (${rights.join(' OR ')}) END` : rights.join(' AND ');
const query = `SELECT r.rolsuper AS super, count(t.oid) ${only.length ? 'FILTER (WHERE t.relname = ANY($1))' : ''}::int AS tables, coalesce(bool_and(${expected}), false) AS rows
  FROM pg_roles r LEFT JOIN pg_class t ON t.relkind IN ('r', 'p') AND t.relnamespace = 'public'::regnamespace
  WHERE r.rolname = current_user GROUP BY 1`;

(async () => {
  await client.connect();
  const { super: superuser, tables, rows } = (await client.query(query, only.length ? [only] : [])).rows[0];
  await client.end();
  if (superuser || !tables || !rows || (only.length && tables !== only.length)) throw new Error(`superuser=${superuser} tables=${tables} rows=${rows}`);
  console.log(`ok, ${tables} tables`);
})().catch((error) => {
  console.error(`Compte de base de l'application inutilisable : ${error.message}. Jouer deploy-timescaledb.yml --tags app-role.`);
  process.exit(1);
});
