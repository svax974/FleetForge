// Compte des services PapangMetrics : il se connecte, lit et écrit les lignes, et n'est pas superutilisateur.
const { Client } = require('pg');
const { readFileSync } = require('fs');

const ca = process.env.CHECK_CA;
const client = new Client({ ssl: ca ? { ca: readFileSync(ca).toString() } : undefined, connectionTimeoutMillis: 10000 });
const can = ['SELECT', 'INSERT', 'UPDATE', 'DELETE'].map((right) => `has_table_privilege(t.oid, '${right}')`).join(' AND ');
const query = `SELECT r.rolsuper AS super, count(t.oid)::int AS tables, coalesce(bool_and(${can}), false) AS rows
  FROM pg_roles r LEFT JOIN pg_class t ON t.relkind IN ('r', 'p') AND t.relnamespace = 'public'::regnamespace
  WHERE r.rolname = current_user GROUP BY 1`;

(async () => {
  await client.connect();
  const { super: superuser, tables, rows } = (await client.query(query)).rows[0];
  await client.end();
  if (superuser || !tables || !rows) throw new Error(`superuser=${superuser} tables=${tables} rows=${rows}`);
  console.log(`ok, ${tables} tables`);
})().catch((error) => {
  console.error(`Compte de base de l'application inutilisable : ${error.message}. Jouer deploy-timescaledb.yml --tags app-role.`);
  process.exit(1);
});
