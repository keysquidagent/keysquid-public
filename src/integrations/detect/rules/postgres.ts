import type { DetectRule } from "../types";

export const postgres: DetectRule = {
  id: "postgres",
  providerId: "postgres",
  service: { name: "PostgreSQL", color: "#336791" },
  values: [/\b((?:postgres(?:ql)?):\/\/[^:\s/@]+:[^@\s]{6,}@[^\s'"]+)/],
  names: [/^(DATABASE_URL|POSTGRES_URL(_NON_POOLING)?|POSTGRES_PRISMA_URL|DIRECT_URL)$/, /^(PGPASSWORD|POSTGRES_PASSWORD)$/],
  companions: [{ name: /^(PGHOST|PGUSER|PGDATABASE|PGPORT|POSTGRES_(HOST|USER|DATABASE))$/, field: "appHost" }],
  // Branded hosts: the logo people recognise.
  hosts: [
    { re: /@[^/?#\s]*\.neon\.tech(?::\d+)?(?:[/?#]|$)/, service: { name: "Neon", color: "#00E599", icon: "neon" } },
    { re: /@[^/?#\s]*\.(?:supabase\.co|pooler\.supabase\.com)(?::\d+)?(?:[/?#]|$)/, service: { name: "Supabase Postgres", color: "#3ECF8E", icon: "supabase" } },
    { re: /@[^/?#\s]*\.render\.com(?::\d+)?(?:[/?#]|$)/, service: { name: "Render Postgres", color: "#4F46E5", icon: "render" } },
    { re: /@[^/?#\s]*\.(?:rlwy\.net|railway\.internal|railway\.app)(?::\d+)?(?:[/?#]|$)/, service: { name: "Railway Postgres", color: "#7B3FE4", icon: "railway" } },
  ],
  noHint: true,
  advanced: true,
  // Neon's *_owner role can create roles, so the app's own URL is enough. Checked live first.
  selfConnect: {
    map: [{ name: /^(DATABASE_URL|POSTGRES_URL|DIRECT_URL)$/, fields: ["adminUrl"] }],
    services: ["Neon"],
    note: "Neon's owner role can create roles, so your app's own connection string works. Keysquid checks it first.",
  },
  connect: { url: "https://www.postgresql.org/docs/current/sql-createrole.html", label: "How to get an admin connection string", field: "adminUrl", scopes: "A login with CREATEROLE. Keysquid creates a fresh login role on every rotation." },
};
