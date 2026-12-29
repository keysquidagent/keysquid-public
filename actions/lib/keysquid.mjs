#!/usr/bin/env node

// src/lib/env-compat.ts
for (let [k, v] of Object.entries(process.env))
  if (k.startsWith("KEYWHEEL_") && v !== void 0) {
    let n2 = "KEYSQUID_" + k.slice(9);
    process.env[n2] === void 0 && (process.env[n2] = v);
  }

// cli/index.ts
import { spawn, execFileSync as execFileSync5 } from "node:child_process";
import { chmodSync, existsSync as existsSync5, mkdirSync, readdirSync, readFileSync as readFileSync5, statSync as statSync2, writeFileSync as writeFileSync2 } from "node:fs";
import { homedir, hostname } from "node:os";
import { join as join5, relative as relative2, resolve as resolve2 } from "node:path";

// src/lib/scan/rules.ts
import { createHash as createHash2 } from "node:crypto";

// src/integrations/detect/settings.ts
var EXACT = /* @__PURE__ */ new Set([
  "NODE_ENV",
  "PORT",
  "HOST",
  "HOSTNAME",
  "TZ",
  "LANG",
  "LC_ALL",
  "DEBUG",
  "LOG_LEVEL",
  "LOGLEVEL",
  "LOG_FORMAT",
  "APP_ENV",
  "ENV",
  "ENVIRONMENT",
  "RAILS_ENV",
  "RACK_ENV",
  "FLASK_ENV",
  "DJANGO_SETTINGS_MODULE",
  "PYTHONUNBUFFERED",
  "PYTHONPATH",
  "NEXT_TELEMETRY_DISABLED",
  "NPM_CONFIG_PRODUCTION",
  "WEB_CONCURRENCY",
  "NODE_OPTIONS",
  "GENERATE_SOURCEMAP",
  "CI",
  "APP_NAME",
  "APP_URL",
  "BASE_URL",
  "SITE_URL",
  "PUBLIC_URL",
  "NEXTAUTH_URL",
  "VERCEL_URL",
  "CORS_ORIGIN",
  "ALLOWED_HOSTS",
  "REGION",
  "AWS_REGION",
  "AWS_DEFAULT_REGION",
  "TWILIO_ACCOUNT_SID",
  "MAILGUN_DOMAIN",
  "DD_SITE",
  "SENTRY_ENVIRONMENT",
  "PRELAUNCH",
  "MAINTENANCE",
  "MAINTENANCE_MODE"
]), PREFIXES = ["NEXT_PUBLIC_", "VITE_", "PUBLIC_", "REACT_APP_", "EXPO_PUBLIC_", "NUXT_PUBLIC_", "GATSBY_", "STORYBOOK_"], FLAG_PREFIXES = ["ENABLE_", "DISABLE_", "FEATURE_", "FF_", "FLAG_", "USE_", "ALLOW_", "SHOW_", "HIDE_"], SUFFIX = "_(ID|IDS|SID|MODEL|MODELS|DIR|PATH|PORT|HOST|HOSTNAME|DOMAIN|REGION|ZONE|LOCATION|VERSION|EMAIL|EMAILS|FROM|TO|REPLY_TO|NAME|SLUG|TZ|LOCALE|LANGUAGE|MODE|LEVEL|ENV|STAGE|CAP|LIMIT|MAX|MIN|HOURS|DAYS|MINUTES|SECONDS|MS|TIMEOUT|TTL|SIZE|COUNT|TARGET|INTERVAL|RATE|USD|EUR|CURRENCY|BUCKET|QUEUE|TOPIC|CHANNEL|ENABLED|DISABLED|FLAG|FLAGS|LAUNCH)", PRICE = "(^|_)PRICE(_|$)", SECRETISH_SRC = "(KEY|SECRET|TOKEN|PASS|PWD|PRIVATE|CREDENTIAL|AUTH|DSN|SERVICE_ROLE|SALT|SIGNING|COOKIE|SESSION|WEBHOOK)", SECRETISH = new RegExp(SECRETISH_SRC), CREDENTIAL_URL = /^(DATABASE|DB|POSTGRES|POSTGRESQL|PG|MYSQL|MARIADB|MONGO|MONGODB|REDIS|KV|RABBITMQ|AMQP|KAFKA|ELASTIC|ELASTICSEARCH|CLICKHOUSE|TURSO|LIBSQL|DIRECT|SHADOW_DATABASE|CACHE|BROKER|CELERY_BROKER|QUEUE)(_[A-Z0-9]+)*_(URL|URI)$|_(DATABASE|DB|REDIS|MONGO|MONGODB|POSTGRES|PG|MYSQL)_(URL|URI)$/, SETTING_RE = new RegExp(`(${SUFFIX}$)|${PRICE}`), SETTING_NAME_SQL = `^(${[...EXACT].join("|")}|(${PREFIXES.join("|")}).*|(${FLAG_PREFIXES.join("|")}).*|.*${SUFFIX}|(.*_)?PRICE(_.*)?)$`;
var CREDENTIAL_URL_SQL = CREDENTIAL_URL.source;

// src/integrations/detect/rules/openai.ts
var openai = {
  id: "openai",
  providerId: "openai",
  service: { name: "OpenAI", color: "#10A37F" },
  values: [/\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,200}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})\b/, /\b(sk-[A-Za-z0-9]{48})\b/],
  names: [/^OPENAI_(API_)?KEY$/],
  companions: [{ name: /^OPENAI_ADMIN_KEY$/, field: "adminKey" }, { name: /^OPENAI_PROJECT_ID$/, field: "projectId" }, { name: /^OPENAI_ORG(ANIZATION)?(_ID)?$/, field: "organization" }],
  selfConnect: { map: [{ name: /^OPENAI_ADMIN_KEY$/, fields: ["adminKey"] }], note: "Your environment already has an OpenAI admin key, so Keysquid can use it as the connection." },
  connect: { url: "https://platform.openai.com/settings/organization/admin-keys", label: "Create an admin key", field: "adminKey", scopes: "Admin keys can manage project keys but can't call models. Only organization owners can create one." },
  scan: { id: "openai", name: "OpenAI API key" }
};

// src/integrations/detect/rules/anthropic.ts
var anthropic = {
  id: "anthropic",
  providerId: "anthropic",
  service: { name: "Anthropic", color: "#C96442" },
  values: [/\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,120})\b/],
  names: [/^ANTHROPIC_(API_)?KEY$/, /^CLAUDE_API_KEY$/],
  companions: [{ name: /^ANTHROPIC_ADMIN_KEY$/, field: "adminKey" }],
  selfConnect: { map: [{ name: /^ANTHROPIC_ADMIN_KEY$/, fields: ["adminKey"] }], note: "Your environment already has an Anthropic admin key, so Keysquid can use it to switch off old keys." },
  // [?] page path taken from the Claude Console docs navigation; verify before launch.
  connect: { url: "https://platform.claude.com/settings/admin-keys", label: "Create an admin key (optional)", field: "adminKey", scopes: "Optional: lets Keysquid switch off the old key for you. New keys are still created by you, and Keysquid reminds you when." },
  scan: { id: "anthropic", name: "Anthropic API key" }
};

// src/integrations/detect/rules/openrouter.ts
var openrouter = {
  id: "openrouter",
  providerId: "openrouter",
  service: { name: "OpenRouter", color: "#6467F2" },
  values: [/\b(sk-or-v1-[a-f0-9]{64})\b/],
  names: [/^OPENROUTER_(API_)?KEY$/],
  connect: { url: "https://openrouter.ai/settings/management-keys", label: "Create a management key", field: "managementKey", scopes: "Management keys can create and delete keys but can't call models. Set an expiry if you like." },
  scan: { id: "openrouter", name: "OpenRouter API key" }
};

// src/integrations/detect/rules/gemini.ts
var gemini = {
  id: "gemini",
  providerId: "gemini",
  service: { name: "Google Gemini", color: "#4285F4" },
  values: [/\b(AIza[0-9A-Za-z_-]{35})\b/],
  names: [/^GEMINI_API_KEY$/, /^GOOGLE_(GENERATIVE_AI_)?API_KEY$/],
  advanced: !0,
  connect: { url: "https://docs.cloud.google.com/api-keys/docs/reference/rest/v2/projects.locations.keys/create", label: "Create a service account key", field: "serviceAccountJson", scopes: "A service account with the API Keys Admin role on the project." },
  scan: { id: "gemini", name: "Google API key" }
};

// src/integrations/detect/rules/pinecone.ts
var pinecone = {
  id: "pinecone",
  providerId: "pinecone",
  service: { name: "Pinecone", color: "#1B17F5" },
  values: [/\b(pcsk_[A-Za-z0-9_]{40,})\b/],
  names: [/^PINECONE_API_KEY$/],
  advanced: !0,
  connect: { url: "https://app.pinecone.io", label: "Create a service account", field: "clientSecret", scopes: "Organization settings \u2192 Access \u2192 Service accounts." }
};

// src/integrations/detect/rules/aws-iam.ts
var awsIam = {
  id: "aws-iam",
  providerId: "aws-iam",
  service: { name: "AWS", color: "#FF9900", icon: "aws-iam" },
  values: [/\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b/],
  names: [/^AWS_ACCESS_KEY_ID$/, /^AWS_SECRET_ACCESS_KEY$/],
  outputs: [{ name: /SECRET/, output: "secretAccessKey" }, { name: /ACCESS_KEY_ID$/, output: "accessKeyId" }],
  companions: [{ name: /^AWS_(DEFAULT_)?REGION$/, field: "region" }],
  minLength: 40,
  entropy: 4,
  advanced: !0,
  connect: { url: "https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateAccessKey.html", label: "Create a rotator key", field: "secretAccessKey", scopes: "A separate IAM user allowed only iam:CreateAccessKey, iam:DeleteAccessKey and iam:ListAccessKeys on your app's user." },
  scan: { id: "aws-access-key", name: "AWS access key ID" }
};

// src/integrations/detect/rules/cloudflare.ts
var groups = encodeURIComponent(JSON.stringify([{ key: "api_tokens", type: "edit" }])), cloudflare = {
  id: "cloudflare",
  providerId: "cloudflare",
  service: { name: "Cloudflare", color: "#F38020" },
  values: [/\b(cf(?:ut|at|k)_[A-Za-z0-9]{40,})\b/],
  names: [/^(CLOUDFLARE|CF)_API_TOKEN$/],
  companions: [{ name: /^(CLOUDFLARE|CF)_ACCOUNT_ID$/, field: "accountId" }],
  minLength: 40,
  entropy: 4,
  // The app's own token is read by the agent so new tokens copy its permissions (no ID to look up).
  prefill: [{ name: /^(CLOUDFLARE|CF)_API_TOKEN$/, field: "sourceToken" }],
  advanced: !0,
  connect: { url: `https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=${groups}&accountId=*&zoneId=all&name=Keysquid`, label: "Create a token-management token", field: "token", scopes: "Prefilled with API Tokens: Edit. Check the permission is listed before you create it." }
};

// src/integrations/detect/rules/github-app.ts
var githubApp = {
  id: "github-app",
  providerId: "github-app",
  service: { name: "GitHub App", color: "#24292F", icon: "github-app" },
  names: [/^GITHUB_APP_PRIVATE_KEY$/],
  companions: [{ name: /^GITHUB_APP_ID$/, field: "appId" }, { name: /^GITHUB_(APP_)?INSTALLATION_ID$/, field: "installationId" }],
  minLength: 100,
  entropy: 4,
  advanced: !0,
  connect: { url: "https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app", label: "Find your app's private key", field: "privateKey", scopes: "Installation tokens expire within the hour, so Keysquid mints fresh ones." }
};

// src/integrations/detect/rules/supabase.ts
var supabase = {
  id: "supabase",
  providerId: "supabase",
  service: { name: "Supabase", color: "#3ECF8E" },
  values: [/\b(sb_secret_[A-Za-z0-9_-]{20,})\b/],
  names: [/^SUPABASE_(SECRET_KEY|SERVICE_ROLE_KEY)$/],
  companions: [{ name: /^(NEXT_PUBLIC_)?SUPABASE_URL$/, field: "projectRef" }],
  connect: { url: "https://supabase.com/dashboard/account/tokens", label: "Create an access token", field: "token", scopes: "A personal access token (sbp_\u2026). Keysquid uses it to create and delete secret keys for this project." },
  scan: { id: "supabase", name: "Supabase secret key" }
};

// src/integrations/detect/rules/postgres.ts
var postgres = {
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
    { re: /@[^/?#\s]*\.(?:rlwy\.net|railway\.internal|railway\.app)(?::\d+)?(?:[/?#]|$)/, service: { name: "Railway Postgres", color: "#7B3FE4", icon: "railway" } }
  ],
  noHint: !0,
  advanced: !0,
  // Neon's *_owner role can create roles, so the app's own URL is enough. Checked live first.
  selfConnect: {
    map: [{ name: /^(DATABASE_URL|POSTGRES_URL|DIRECT_URL)$/, fields: ["adminUrl"] }],
    services: ["Neon"],
    note: "Neon's owner role can create roles, so your app's own connection string works. Keysquid checks it first."
  },
  connect: { url: "https://www.postgresql.org/docs/current/sql-createrole.html", label: "How to get an admin connection string", field: "adminUrl", scopes: "A login with CREATEROLE. Keysquid creates a fresh login role on every rotation." }
};

// src/integrations/detect/rules/mongodb-atlas.ts
var mongodbAtlas = {
  id: "mongodb-atlas",
  providerId: "mongodb-atlas",
  service: { name: "MongoDB Atlas", color: "#00684A" },
  values: [/\b(mongodb\+srv:\/\/[^:\s/@]+:[^@\s]{6,}@[^\s'"/]+\.mongodb\.net[^\s'"]*)/],
  names: [/^(MONGODB_URI|MONGO_URL|MONGODB_URL)$/],
  advanced: !0,
  noHint: !0,
  connect: { url: "https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2/", label: "Create a service account", field: "clientSecret", scopes: "Organization \u2192 Access manager \u2192 Service accounts, with Project Owner on this project." }
};

// src/integrations/detect/rules/mongodb-credentials.ts
var mongodbCredentials = {
  id: "mongodb-credentials",
  providerId: "mongodb-credentials",
  service: { name: "MongoDB", color: "#47A248" },
  values: [/\b(mongodb(?:\+srv)?:\/\/[^:\s/@]+:[^@\s]{6,}@[^\s'"]+)/],
  names: [/^MONGODB_PASSWORD$/],
  noHint: !0,
  advanced: !0,
  connect: { url: "https://www.mongodb.com/docs/manual/reference/method/db.createUser/", label: "Use an admin connection string", field: "adminPassword" }
};

// src/integrations/detect/rules/mysql-credentials.ts
var mysqlCredentials = {
  id: "mysql-credentials",
  providerId: "mysql-credentials",
  service: { name: "MySQL", color: "#00758F" },
  values: [/\b(mysql:\/\/[^:\s/@]+:[^@\s]{6,}@[^\s'"]+)/],
  names: [/^(MYSQL_URL|MYSQL_PASSWORD)$/],
  noHint: !0,
  advanced: !0,
  connect: { url: "https://dev.mysql.com/doc/refman/8.0/en/create-user.html", label: "Use an admin connection string", field: "" }
};

// src/integrations/detect/rules/redis-credentials.ts
var redisCredentials = {
  id: "redis-credentials",
  providerId: "redis-credentials",
  service: { name: "Redis", color: "#DC382D" },
  values: [/\b(rediss?:\/\/[^:\s/@]*:[^@\s]{6,}@[^\s'"]+)/],
  names: [/^(REDIS_URL|KV_URL|REDIS_PASSWORD)$/],
  noHint: !0,
  advanced: !0,
  connect: { url: "https://redis.io/docs/latest/operate/oss_and_stack/management/security/acl/", label: "Use an admin connection URL", field: "adminPassword" }
};

// src/integrations/detect/rules/mssql-credentials.ts
var mssqlCredentials = {
  id: "mssql-credentials",
  providerId: "mssql-credentials",
  service: { name: "SQL Server", color: "#CC2927" },
  names: [/^MSSQL_(CONNECTION_STRING|PASSWORD)$/],
  minLength: 8,
  entropy: 2.5,
  advanced: !0,
  connect: { url: "https://learn.microsoft.com/sql/t-sql/statements/create-login-transact-sql", label: "Use an admin connection string", field: "" }
};

// src/integrations/detect/rules/oracledb-credentials.ts
var oracledbCredentials = {
  id: "oracledb-credentials",
  providerId: "oracledb-credentials",
  service: { name: "Oracle Database", color: "#C74634" },
  names: [/^ORACLE_PASSWORD$/],
  minLength: 8,
  entropy: 2.5,
  advanced: !0,
  connect: { url: "https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/ALTER-USER.html", label: "Use an admin login", field: "" }
};

// src/integrations/detect/rules/ldap-password.ts
var ldapPassword = {
  id: "ldap-password",
  providerId: "ldap-password",
  service: { name: "LDAP", color: "#2E5C8A" },
  names: [/^LDAP_BIND_PASSWORD$/],
  companions: [{ name: /^LDAP_(BIND_DN|URL)$/, field: "bindDn" }],
  minLength: 8,
  entropy: 2.5,
  advanced: !0,
  connect: { url: "https://ldap.com/the-ldap-modify-operation/", label: "Use an admin bind", field: "bindPassword" }
};

// src/integrations/detect/rules/twilio.ts
var twilio = {
  id: "twilio",
  providerId: "twilio",
  service: { name: "Twilio", color: "#F22F46" },
  values: [/\b(SK[0-9a-fA-F]{32})\b/],
  names: [/^TWILIO_(API_KEY|API_SECRET|AUTH_TOKEN)$/],
  outputs: [{ name: /SECRET|AUTH_TOKEN/, output: "secret" }, { name: /API_KEY$/, output: "sid" }],
  companions: [{ name: /^TWILIO_ACCOUNT_SID$/, field: "accountSid" }],
  minLength: 32,
  entropy: 3,
  // The auth token can manage API keys, so an app that has it can connect itself.
  selfConnect: {
    map: [
      { name: /^TWILIO_ACCOUNT_SID$/, fields: ["username"] },
      { name: /^TWILIO_AUTH_TOKEN$/, fields: ["password"] }
    ],
    config: [{ name: /^TWILIO_ACCOUNT_SID$/, field: "accountSid" }],
    note: "Your app's Account SID and auth token can manage API keys, so Keysquid can use them as the connection."
  },
  prefill: [{ name: /^TWILIO_ACCOUNT_SID$/, field: "accountSid" }],
  advanced: !0,
  connect: { url: "https://1console.twilio.com/go?to=/account/__account__/settings/us1/api-keys/list", label: "Create a Main API key", field: "username", scopes: "Only Main keys can manage other keys." },
  scan: { id: "twilio", name: "Twilio API key" }
};

// src/integrations/detect/rules/sendgrid.ts
var sendgrid = {
  id: "sendgrid",
  providerId: "sendgrid",
  service: { name: "SendGrid", color: "#1A82E2" },
  values: [/\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/],
  names: [/^SENDGRID_API_KEY$/],
  selfConnect: { map: [{ name: /^SENDGRID_API_KEY$/, fields: ["adminKey"] }], note: "Works if this key has the API Keys permission (Full Access keys do). Keysquid checks before saving." },
  connect: { url: "https://app.sendgrid.com/settings/api_keys", label: "Create a key-management key", field: "adminKey", scopes: "Restricted access with API Keys: Full Access." },
  scan: { id: "sendgrid", name: "SendGrid API key" }
};

// src/integrations/detect/rules/resend.ts
var resend = {
  id: "resend",
  providerId: "resend",
  service: { name: "Resend", color: "#000000" },
  values: [/\b(re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24})\b/, /\b(re_[A-Za-z0-9_]{20,})\b/],
  names: [/^RESEND_API_KEY$/],
  selfConnect: { map: [{ name: /^RESEND_API_KEY$/, fields: ["adminKey"] }], note: "Works if this is a Full access key. Keysquid checks before saving." },
  connect: { url: "https://resend.com/api-keys", label: "Create a full-access key", field: "adminKey", scopes: "Permission: Full access. New keys Keysquid creates get sending access only." },
  scan: { id: "resend", name: "Resend API key" }
};

// src/integrations/detect/rules/social.ts
var linkedin = {
  id: "linkedin",
  providerId: "linkedin-app-auto",
  service: { name: "LinkedIn", color: "#0A66C2", icon: "linkedin-app-auto" },
  names: [/^LINKEDIN_(CLIENT_)?SECRET$/],
  companions: [{ name: /^LINKEDIN_CLIENT_ID$/, field: "clientId" }],
  selfConnect: { map: [{ name: /^LINKEDIN_(CLIENT_)?SECRET$/, fields: ["clientSecret"] }], config: [{ name: /^LINKEDIN_CLIENT_ID$/, field: "clientId" }], note: "Needs LinkedIn's client credentials access for the app. Keysquid checks before saving." },
  connect: { url: "https://www.linkedin.com/developers/apps", label: "Open your LinkedIn app (Auth tab)", field: "clientSecret" },
  minLength: 12
}, xBearer = {
  id: "x-bearer",
  providerId: "x-bearer",
  service: { name: "X", color: "#000000", icon: "x-bearer" },
  values: [/\b(AAAAAAAAAAAAAAAAAAAAA[A-Za-z0-9%]{40,})\b/],
  names: [/^(X|TWITTER)_BEARER(_TOKEN)?$/],
  connect: { url: "https://developer.x.com/en/portal/dashboard", label: "Open Keys and tokens", field: "apiKey", scopes: "Paste the API key and API key secret; Keysquid uses them only to get Bearer tokens." },
  scan: { id: "x-bearer", name: "X Bearer token" }
};

// src/integrations/detect/rules/mailgun.ts
var mailgun = {
  id: "mailgun",
  providerId: "mailgun",
  service: { name: "Mailgun", color: "#F06B66" },
  values: [/\b(key-[0-9a-z]{32})\b/, /\b([a-f0-9]{32}-[a-f0-9]{8}-[a-f0-9]{8})\b/],
  names: [/^MAILGUN_API_KEY$/],
  companions: [{ name: /^MAILGUN_DOMAIN$/, field: "domain" }],
  selfConnect: { map: [{ name: /^MAILGUN_API_KEY$/, fields: ["adminKey"] }], note: "Works if this is your primary account key or an admin-role key. Keysquid checks before saving." },
  connect: { url: "https://app.mailgun.com/settings/api_security", label: "Create an admin key", field: "adminKey", scopes: "Role: Admin." },
  scan: { id: "mailgun", name: "Mailgun API key" }
};

// src/integrations/detect/rules/datadog.ts
var datadog = {
  id: "datadog",
  providerId: "datadog",
  service: { name: "Datadog", color: "#632CA6" },
  names: [/^(DD|DATADOG)_API_KEY$/],
  companions: [{ name: /^DD_SITE$/, field: "site" }],
  minLength: 32,
  entropy: 3,
  connect: { url: "https://app.datadoghq.com/organization-settings/application-keys", label: "Create an application key", field: "appKey", scopes: "An application key with the api_keys_write scope." }
};

// src/integrations/detect/rules/datadog-application-key.ts
var datadogApplicationKey = {
  id: "datadog-application-key",
  providerId: "datadog-application-key",
  service: { name: "Datadog", color: "#632CA6", icon: "datadog" },
  names: [/^(DD|DATADOG)_APP(LICATION)?_KEY$/],
  minLength: 40,
  entropy: 3,
  connect: { url: "https://app.datadoghq.com/organization-settings/service-accounts", label: "Open service accounts", field: "appKey" }
};

// src/integrations/detect/rules/alchemy.ts
var alchemy = {
  id: "alchemy",
  providerId: "alchemy",
  service: { name: "Alchemy", color: "#363FF9" },
  values: [/\b(https:\/\/[a-z0-9-]+\.g\.alchemy\.com\/v2\/[A-Za-z0-9_-]{20,})/],
  names: [/^ALCHEMY_(API_KEY|RPC_URL)$/],
  minLength: 20,
  entropy: 3.5,
  noHint: !0,
  connect: { url: "https://www.alchemy.com/docs/admin-api/apps/create-app", label: "Create an Admin API key", field: "accessKey", scopes: "Dashboard \u2192 Settings \u2192 Security, with App Management on." }
};

// src/integrations/detect/rules/quicknode.ts
var quicknode = {
  id: "quicknode",
  providerId: "quicknode",
  service: { name: "QuickNode", color: "#0EC9A5" },
  values: [/\b(https:\/\/[a-z0-9-]+(?:\.[a-z0-9-]+)*\.quiknode\.pro\/[A-Za-z0-9]{20,}\/?)/],
  names: [/^QUICKNODE_(RPC_URL|TOKEN)$/],
  noHint: !0,
  connect: { url: "https://www.quicknode.com/docs/admin-api/endpoint-security/v0-endpoints-id-security-tokens", label: "Create a Console API key", field: "apiKey" }
};

// src/integrations/detect/rules/stripe.ts
var stripe = {
  id: "stripe",
  providerId: "stripe",
  service: { name: "Stripe", color: "#635BFF" },
  values: [/\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,99})\b/],
  names: [/^STRIPE_(SECRET|API|RESTRICTED)_KEY$/],
  connect: { url: "https://dashboard.stripe.com/apikeys", label: "Open Stripe API keys", field: "" },
  scan: { id: "stripe", name: "Stripe secret key" }
};

// src/integrations/detect/rules/fireworks-api-key.ts
var fireworks = {
  id: "fireworks-api-key",
  providerId: "fireworks-api-key",
  service: { name: "Fireworks AI", color: "#6720FF" },
  values: [/\b(fw_[A-Za-z0-9]{20,})\b/],
  names: [/^FIREWORKS_API_KEY$/],
  connect: { url: "https://docs.fireworks.ai/api-reference/create-api-key", label: "Create a service account key", field: "apiKey" }
};

// src/integrations/detect/rules/litellm-api-key.ts
var litellm = {
  id: "litellm-api-key",
  providerId: "litellm-api-key",
  service: { name: "LiteLLM", color: "#1E293B" },
  // Values look like OpenAI's, so only the name decides.
  names: [/^LITELLM_(API|MASTER)_KEY$/],
  minLength: 16,
  entropy: 3,
  connect: { url: "https://docs.litellm.ai/docs/proxy/virtual_keys", label: "Use your proxy's master key", field: "masterKey" }
};

// src/integrations/detect/rules/gcp-service-account-key.ts
var gcpServiceAccountKey = {
  id: "gcp-service-account-key",
  providerId: "gcp-service-account-key",
  service: { name: "Google Cloud", color: "#4285F4" },
  values: [/(\{[\s\S]*"type"\s*:\s*"service_account"[\s\S]*\})/],
  names: [/^(GOOGLE_APPLICATION_CREDENTIALS_JSON|GCP_SA_KEY|GOOGLE_CREDENTIALS)$/],
  minLength: 200,
  entropy: 4,
  noHint: !0,
  advanced: !0,
  connect: { url: "https://cloud.google.com/iam/docs/keys-create-delete", label: "Create a rotator service account key", field: "serviceAccountJson" }
};

// src/integrations/detect/rules/cloudflare-r2-access-key.ts
var cloudflareR2 = {
  id: "cloudflare-r2-access-key",
  providerId: "cloudflare-r2-access-key",
  service: { name: "Cloudflare R2", color: "#F38020" },
  names: [/^R2_(ACCESS_KEY_ID|SECRET_ACCESS_KEY)$/],
  outputs: [{ name: /SECRET/, output: "secretAccessKey" }, { name: /ACCESS_KEY_ID$/, output: "accessKeyId" }],
  companions: [{ name: /^R2_(ENDPOINT|ACCOUNT_ID|BUCKET)$/, field: "accountId" }],
  minLength: 32,
  entropy: 3,
  advanced: !0,
  connect: { url: "https://developers.cloudflare.com/r2/api/tokens/", label: "Create an account API token", field: "token" }
};

// src/integrations/detect/rules/databricks-service-principal-secret.ts
var databricks = {
  id: "databricks-service-principal-secret",
  providerId: "databricks-service-principal-secret",
  service: { name: "Databricks", color: "#FF3621", icon: "databricks" },
  values: [/\b(dose[a-f0-9]{32,})\b/],
  names: [/^DATABRICKS_CLIENT_SECRET$/],
  companions: [{ name: /^DATABRICKS_(HOST|CLIENT_ID)$/, field: "host" }],
  minLength: 32,
  entropy: 3,
  advanced: !0,
  connect: { url: "https://docs.databricks.com/en/dev-tools/auth/oauth-m2m.html", label: "Create an admin service principal", field: "clientSecret" }
};

// src/integrations/detect/rules/convex-access-key.ts
var convex = {
  id: "convex-access-key",
  providerId: "convex-access-key",
  service: { name: "Convex", color: "#EE342F" },
  values: [/\b((?:prod|dev|preview):[a-z0-9-]+\|[A-Za-z0-9=]+)/],
  names: [/^CONVEX_DEPLOY_KEY$/],
  connect: { url: "https://docs.convex.dev/production/hosting/", label: "Create a team access token", field: "token" }
};

// src/integrations/detect/rules/dbt-service-token.ts
var dbt = {
  id: "dbt-service-token",
  providerId: "dbt-service-token",
  service: { name: "dbt Cloud", color: "#FF694B" },
  values: [/\b(dbt[cu]_[A-Za-z0-9_-]{40,})\b/],
  names: [/^DBT_CLOUD_API_TOKEN$/],
  connect: { url: "https://docs.getdbt.com/docs/dbt-cloud-apis/service-tokens", label: "Create an admin service token", field: "token" }
};

// src/integrations/detect/rules/auth0-client-secret.ts
var auth0 = {
  id: "auth0-client-secret",
  providerId: "auth0-client-secret",
  service: { name: "Auth0", color: "#EB5424" },
  names: [/^AUTH0_CLIENT_SECRET$/],
  companions: [{ name: /^AUTH0_(CLIENT_ID|DOMAIN|ISSUER_BASE_URL)$/, field: "domain" }],
  minLength: 32,
  entropy: 3.5,
  advanced: !0,
  connect: { url: "https://auth0.com/docs/get-started/auth0-overview/create-applications/machine-to-machine-apps", label: "Create a machine-to-machine app", field: "clientSecret" }
};

// src/integrations/detect/rules/azure-client-secret.ts
var azure = {
  id: "azure-client-secret",
  providerId: "azure-client-secret",
  service: { name: "Microsoft Entra ID", color: "#0078D4" },
  values: [/\b([A-Za-z0-9_~.-]{3}8Q~[A-Za-z0-9_~.-]{31,34})(?![A-Za-z0-9_~.-])/],
  names: [/^AZURE_CLIENT_SECRET$/],
  companions: [{ name: /^AZURE_(CLIENT_ID|TENANT_ID)$/, field: "tenantId" }],
  minLength: 30,
  entropy: 3.5,
  advanced: !0,
  connect: { url: "https://learn.microsoft.com/entra/identity-platform/quickstart-register-app", label: "Register a rotator app", field: "clientSecret" }
};

// src/integrations/detect/rules/okta-client-secret.ts
var okta = {
  id: "okta-client-secret",
  providerId: "okta-client-secret",
  service: { name: "Okta", color: "#007DC1" },
  names: [/^OKTA_CLIENT_SECRET$/],
  companions: [{ name: /^OKTA_(CLIENT_ID|DOMAIN|ORG_URL|ISSUER)$/, field: "domain" }],
  minLength: 32,
  entropy: 3.5,
  advanced: !0,
  connect: { url: "https://developer.okta.com/docs/guides/create-an-api-token/main/", label: "Create an API token", field: "apiToken" }
};

// src/integrations/detect/rules/salesforce.ts
var salesforce = {
  id: "salesforce",
  providerId: "salesforce",
  service: { name: "Salesforce", color: "#00A1E0" },
  names: [/^(SALESFORCE|SF)_CLIENT_SECRET$/],
  companions: [{ name: /^(SALESFORCE|SF)_(CLIENT_ID|INSTANCE_URL|LOGIN_URL)$/, field: "instanceUrl" }],
  minLength: 32,
  entropy: 3.5,
  advanced: !0,
  connect: { url: "https://help.salesforce.com/s/articleView?id=sf.connected_app_create.htm", label: "Open your connected app", field: "consumerSecret" }
};

// src/integrations/detect/rules/snowflake-user-key-pair.ts
var snowflake = {
  id: "snowflake-user-key-pair",
  providerId: "snowflake-user-key-pair",
  service: { name: "Snowflake", color: "#29B5E8" },
  names: [/^SNOWFLAKE_PRIVATE_KEY$/],
  companions: [{ name: /^SNOWFLAKE_(ACCOUNT|USER|WAREHOUSE|DATABASE|ROLE)$/, field: "account" }],
  minLength: 100,
  entropy: 4,
  advanced: !0,
  connect: { url: "https://docs.snowflake.com/en/user-guide/key-pair-auth", label: "Set up key-pair auth", field: "adminPrivateKey" }
};

// src/integrations/detect/rules/services.ts
var svc = (r) => {
  let { docs, ...rest } = r;
  return { ...rest, providerId: null, connect: { url: docs, label: "Open docs", field: "" } };
}, services = [
  svc({ id: "github-token", service: { name: "GitHub", color: "#24292F", icon: "github-app" }, values: [/\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b/], names: [/^(GITHUB_TOKEN|GH_TOKEN|GITHUB_PAT)$/], docs: "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens", scan: { id: "github-pat", name: "GitHub token" } }),
  svc({ id: "gitlab-token", service: { name: "GitLab", color: "#FC6D26", icon: "gitlab" }, values: [/\b(glpat-[A-Za-z0-9_-]{20,})\b/], names: [/^GITLAB_TOKEN$/], docs: "https://docs.gitlab.com/user/profile/personal_access_tokens/", scan: { id: "gitlab-pat", name: "GitLab token" } }),
  svc({ id: "slack-token", service: { name: "Slack", color: "#4A154B" }, values: [/\b(xox[baprs]-[A-Za-z0-9-]{10,72})\b/], names: [/^SLACK_(BOT|USER|APP)_TOKEN$/], docs: "https://api.slack.com/authentication/token-types", scan: { id: "slack-token", name: "Slack token" } }),
  svc({ id: "slack-webhook", service: { name: "Slack", color: "#4A154B" }, values: [/(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{20,})/], names: [/^SLACK_WEBHOOK(_URL)?$/], docs: "https://api.slack.com/messaging/webhooks", scan: { id: "slack-webhook", name: "Slack webhook" } }),
  svc({ id: "stripe-webhook", service: { name: "Stripe", color: "#635BFF", icon: "stripe" }, values: [/\b(whsec_[A-Za-z0-9]{24,})\b/], names: [/^STRIPE_WEBHOOK_SECRET$/], docs: "https://docs.stripe.com/webhooks#roll-endpoint-secrets" }),
  svc({ id: "vercel-token", service: { name: "Vercel", color: "#111111", icon: "vercel" }, values: [/\b(vc[pciark]_[A-Za-z0-9]{20,})\b/], names: [/^VERCEL_(TOKEN|API_TOKEN)$/], docs: "https://vercel.com/account/settings/tokens" }),
  svc({ id: "netlify-token", service: { name: "Netlify", color: "#00AD9F", icon: "netlify" }, values: [/\b(nfp_[A-Za-z0-9]{36,})\b/], names: [/^NETLIFY_AUTH_TOKEN$/], docs: "https://app.netlify.com/user/applications#personal-access-tokens" }),
  svc({ id: "heroku-token", service: { name: "Heroku", color: "#430098", icon: "heroku" }, values: [/\b(HRKU-[A-Za-z0-9_-]{20,})\b/], names: [/^HEROKU_API_KEY$/], docs: "https://devcenter.heroku.com/articles/authentication" }),
  svc({ id: "digitalocean-token", service: { name: "DigitalOcean", color: "#0080FF", icon: "digitalocean" }, values: [/\b(do[por]_v1_[a-f0-9]{64})\b/], names: [/^(DIGITALOCEAN_TOKEN|DO_API_TOKEN)$/], docs: "https://docs.digitalocean.com/reference/api/create-personal-access-token/" }),
  svc({ id: "fly-token", service: { name: "Fly.io", color: "#8B5CF6", icon: "fly" }, values: [/(FlyV1 fm2_[A-Za-z0-9+/=_,-]+)/], names: [/^FLY_API_TOKEN$/], docs: "https://fly.io/docs/security/tokens/" }),
  svc({ id: "render-token", service: { name: "Render", color: "#4F46E5", icon: "render" }, values: [/\b(rnd_[A-Za-z0-9]{32})\b/], names: [/^RENDER_API_KEY$/], docs: "https://render.com/docs/api#1-create-an-api-key" }),
  svc({ id: "railway-token", service: { name: "Railway", color: "#7B3FE4", icon: "railway" }, names: [/^RAILWAY_(API_)?TOKEN$/], minLength: 32, entropy: 3, docs: "https://docs.railway.com/reference/public-api" }),
  svc({ id: "doppler-token", service: { name: "Doppler", color: "#3391FF", icon: "doppler" }, values: [/\b(dp\.(?:st|pt|sa|ct|scim|audit)\.[A-Za-z0-9._-]{40,})\b/], names: [/^DOPPLER_TOKEN$/], docs: "https://docs.doppler.com/docs/service-tokens" }),
  svc({ id: "vault-token", service: { name: "HashiCorp Vault", color: "#000000", icon: "vault" }, values: [/\b(hv[sbr]\.[A-Za-z0-9_-]{24,})\b/], names: [/^VAULT_TOKEN$/], docs: "https://developer.hashicorp.com/vault/docs/concepts/tokens" }),
  svc({ id: "npm", service: { name: "npm", color: "#CB3837" }, values: [/\b(npm_[A-Za-z0-9]{36})\b/], names: [/^NPM_TOKEN$/], docs: "https://docs.npmjs.com/creating-and-viewing-access-tokens", scan: { id: "npm", name: "npm token" } }),
  svc({ id: "pypi", service: { name: "PyPI", color: "#3775A9" }, values: [/\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})\b/], names: [/^PYPI_(API_)?TOKEN$/], docs: "https://pypi.org/help/#apitoken", scan: { id: "pypi", name: "PyPI token" } }),
  svc({ id: "huggingface", service: { name: "Hugging Face", color: "#FFD21E" }, values: [/\b(hf_[A-Za-z0-9]{34,})\b/], names: [/^(HF_TOKEN|HUGGING_FACE_HUB_TOKEN|HUGGINGFACE_API_KEY)$/], docs: "https://huggingface.co/docs/hub/security-tokens", scan: { id: "huggingface", name: "Hugging Face token" } }),
  svc({ id: "trigger-dev", service: { name: "Trigger.dev", color: "#41FF54" }, values: [/\b(tr_(?:pat|dev|prod|stg)_[A-Za-z0-9]{20,})\b/], names: [/^TRIGGER_(SECRET_KEY|ACCESS_TOKEN)$/], docs: "https://trigger.dev/docs/apikeys" }),
  svc({ id: "terraform-cloud", service: { name: "HCP Terraform", color: "#7B42BC", icon: "terraform-cloud" }, values: [/\b([A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{60,})/], names: [/^(TF_API_TOKEN|TFE_TOKEN)$/], docs: "https://developer.hashicorp.com/terraform/cloud-docs/users-teams-organizations/api-tokens" }),
  svc({ id: "circleci", service: { name: "CircleCI", color: "#343434", icon: "circleci" }, values: [/\b(CCIPAT_[A-Za-z0-9_]{20,})\b/], names: [/^(CIRCLECI_TOKEN|CIRCLE_TOKEN)$/], docs: "https://circleci.com/docs/managing-api-tokens/" }),
  svc({ id: "databricks-token", service: { name: "Databricks", color: "#FF3621", icon: "databricks" }, values: [/\b(dapi[a-f0-9]{32}(?:-\d)?)\b/], names: [/^DATABRICKS_TOKEN$/], docs: "https://docs.databricks.com/en/dev-tools/auth/pat.html" }),
  svc({ id: "supabase-pat", service: { name: "Supabase", color: "#3ECF8E", icon: "supabase" }, values: [/\b(sbp_[a-f0-9]{40})\b/], names: [/^SUPABASE_ACCESS_TOKEN$/], docs: "https://supabase.com/dashboard/account/tokens" }),
  svc({ id: "supabase-jwt", service: { name: "Supabase", color: "#3ECF8E", icon: "supabase" }, names: [/^SUPABASE_SERVICE_KEY$/, /^SUPABASE_JWT_SECRET$/], minLength: 30, entropy: 3.5, docs: "https://supabase.com/docs/guides/api/api-keys" }),
  svc({ id: "sentry", service: { name: "Sentry", color: "#362D59" }, values: [/\b(sntrys_[A-Za-z0-9_=+/-]{40,})/], names: [/^SENTRY_AUTH_TOKEN$/], docs: "https://docs.sentry.io/account/auth-tokens/" }),
  svc({ id: "private-key", service: { name: "Private key", color: "#4A4F66", icon: "custom" }, values: [/(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [^-]*-----)/], docs: "https://keysquid.com/docs/custom" })
];

// src/integrations/detect/index.ts
var DETECT_RULES = [
  anthropic,
  openrouter,
  openai,
  gemini,
  gcpServiceAccountKey,
  fireworks,
  litellm,
  pinecone,
  awsIam,
  cloudflareR2,
  cloudflare,
  githubApp,
  supabase,
  mongodbAtlas,
  mongodbCredentials,
  postgres,
  mysqlCredentials,
  redisCredentials,
  mssqlCredentials,
  oracledbCredentials,
  ldapPassword,
  twilio,
  sendgrid,
  resend,
  mailgun,
  datadogApplicationKey,
  datadog,
  alchemy,
  quicknode,
  stripe,
  databricks,
  convex,
  dbt,
  auth0,
  azure,
  okta,
  salesforce,
  snowflake,
  linkedin,
  xBearer,
  ...services
];

// src/lib/scan/wallet.ts
import { createHash } from "node:crypto";

// src/lib/scan/bip39-english.ts
var BIP39_ENGLISH = "abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual adapt add addict address adjust admit adult advance advice aerobic affair afford afraid again age agent agree ahead aim air airport aisle alarm album alcohol alert alien all alley allow almost alone alpha already also alter always amateur amazing among amount amused analyst anchor ancient anger angle angry animal ankle announce annual another answer antenna antique anxiety any apart apology appear apple approve april arch arctic area arena argue arm armed armor army around arrange arrest arrive arrow art artefact artist artwork ask aspect assault asset assist assume asthma athlete atom attack attend attitude attract auction audit august aunt author auto autumn average avocado avoid awake aware away awesome awful awkward axis baby bachelor bacon badge bag balance balcony ball bamboo banana banner bar barely bargain barrel base basic basket battle beach bean beauty because become beef before begin behave behind believe below belt bench benefit best betray better between beyond bicycle bid bike bind biology bird birth bitter black blade blame blanket blast bleak bless blind blood blossom blouse blue blur blush board boat body boil bomb bone bonus book boost border boring borrow boss bottom bounce box boy bracket brain brand brass brave bread breeze brick bridge brief bright bring brisk broccoli broken bronze broom brother brown brush bubble buddy budget buffalo build bulb bulk bullet bundle bunker burden burger burst bus business busy butter buyer buzz cabbage cabin cable cactus cage cake call calm camera camp can canal cancel candy cannon canoe canvas canyon capable capital captain car carbon card cargo carpet carry cart case cash casino castle casual cat catalog catch category cattle caught cause caution cave ceiling celery cement census century cereal certain chair chalk champion change chaos chapter charge chase chat cheap check cheese chef cherry chest chicken chief child chimney choice choose chronic chuckle chunk churn cigar cinnamon circle citizen city civil claim clap clarify claw clay clean clerk clever click client cliff climb clinic clip clock clog close cloth cloud clown club clump cluster clutch coach coast coconut code coffee coil coin collect color column combine come comfort comic common company concert conduct confirm congress connect consider control convince cook cool copper copy coral core corn correct cost cotton couch country couple course cousin cover coyote crack cradle craft cram crane crash crater crawl crazy cream credit creek crew cricket crime crisp critic crop cross crouch crowd crucial cruel cruise crumble crunch crush cry crystal cube culture cup cupboard curious current curtain curve cushion custom cute cycle dad damage damp dance danger daring dash daughter dawn day deal debate debris decade december decide decline decorate decrease deer defense define defy degree delay deliver demand demise denial dentist deny depart depend deposit depth deputy derive describe desert design desk despair destroy detail detect develop device devote diagram dial diamond diary dice diesel diet differ digital dignity dilemma dinner dinosaur direct dirt disagree discover disease dish dismiss disorder display distance divert divide divorce dizzy doctor document dog doll dolphin domain donate donkey donor door dose double dove draft dragon drama drastic draw dream dress drift drill drink drip drive drop drum dry duck dumb dune during dust dutch duty dwarf dynamic eager eagle early earn earth easily east easy echo ecology economy edge edit educate effort egg eight either elbow elder electric elegant element elephant elevator elite else embark embody embrace emerge emotion employ empower empty enable enact end endless endorse enemy energy enforce engage engine enhance enjoy enlist enough enrich enroll ensure enter entire entry envelope episode equal equip era erase erode erosion error erupt escape essay essence estate eternal ethics evidence evil evoke evolve exact example excess exchange excite exclude excuse execute exercise exhaust exhibit exile exist exit exotic expand expect expire explain expose express extend extra eye eyebrow fabric face faculty fade faint faith fall false fame family famous fan fancy fantasy farm fashion fat fatal father fatigue fault favorite feature february federal fee feed feel female fence festival fetch fever few fiber fiction field figure file film filter final find fine finger finish fire firm first fiscal fish fit fitness fix flag flame flash flat flavor flee flight flip float flock floor flower fluid flush fly foam focus fog foil fold follow food foot force forest forget fork fortune forum forward fossil foster found fox fragile frame frequent fresh friend fringe frog front frost frown frozen fruit fuel fun funny furnace fury future gadget gain galaxy gallery game gap garage garbage garden garlic garment gas gasp gate gather gauge gaze general genius genre gentle genuine gesture ghost giant gift giggle ginger giraffe girl give glad glance glare glass glide glimpse globe gloom glory glove glow glue goat goddess gold good goose gorilla gospel gossip govern gown grab grace grain grant grape grass gravity great green grid grief grit grocery group grow grunt guard guess guide guilt guitar gun gym habit hair half hammer hamster hand happy harbor hard harsh harvest hat have hawk hazard head health heart heavy hedgehog height hello helmet help hen hero hidden high hill hint hip hire history hobby hockey hold hole holiday hollow home honey hood hope horn horror horse hospital host hotel hour hover hub huge human humble humor hundred hungry hunt hurdle hurry hurt husband hybrid ice icon idea identify idle ignore ill illegal illness image imitate immense immune impact impose improve impulse inch include income increase index indicate indoor industry infant inflict inform inhale inherit initial inject injury inmate inner innocent input inquiry insane insect inside inspire install intact interest into invest invite involve iron island isolate issue item ivory jacket jaguar jar jazz jealous jeans jelly jewel job join joke journey joy judge juice jump jungle junior junk just kangaroo keen keep ketchup key kick kid kidney kind kingdom kiss kit kitchen kite kitten kiwi knee knife knock know lab label labor ladder lady lake lamp language laptop large later latin laugh laundry lava law lawn lawsuit layer lazy leader leaf learn leave lecture left leg legal legend leisure lemon lend length lens leopard lesson letter level liar liberty library license life lift light like limb limit link lion liquid list little live lizard load loan lobster local lock logic lonely long loop lottery loud lounge love loyal lucky luggage lumber lunar lunch luxury lyrics machine mad magic magnet maid mail main major make mammal man manage mandate mango mansion manual maple marble march margin marine market marriage mask mass master match material math matrix matter maximum maze meadow mean measure meat mechanic medal media melody melt member memory mention menu mercy merge merit merry mesh message metal method middle midnight milk million mimic mind minimum minor minute miracle mirror misery miss mistake mix mixed mixture mobile model modify mom moment monitor monkey monster month moon moral more morning mosquito mother motion motor mountain mouse move movie much muffin mule multiply muscle museum mushroom music must mutual myself mystery myth naive name napkin narrow nasty nation nature near neck need negative neglect neither nephew nerve nest net network neutral never news next nice night noble noise nominee noodle normal north nose notable note nothing notice novel now nuclear number nurse nut oak obey object oblige obscure observe obtain obvious occur ocean october odor off offer office often oil okay old olive olympic omit once one onion online only open opera opinion oppose option orange orbit orchard order ordinary organ orient original orphan ostrich other outdoor outer output outside oval oven over own owner oxygen oyster ozone pact paddle page pair palace palm panda panel panic panther paper parade parent park parrot party pass patch path patient patrol pattern pause pave payment peace peanut pear peasant pelican pen penalty pencil people pepper perfect permit person pet phone photo phrase physical piano picnic picture piece pig pigeon pill pilot pink pioneer pipe pistol pitch pizza place planet plastic plate play please pledge pluck plug plunge poem poet point polar pole police pond pony pool popular portion position possible post potato pottery poverty powder power practice praise predict prefer prepare present pretty prevent price pride primary print priority prison private prize problem process produce profit program project promote proof property prosper protect proud provide public pudding pull pulp pulse pumpkin punch pupil puppy purchase purity purpose purse push put puzzle pyramid quality quantum quarter question quick quit quiz quote rabbit raccoon race rack radar radio rail rain raise rally ramp ranch random range rapid rare rate rather raven raw razor ready real reason rebel rebuild recall receive recipe record recycle reduce reflect reform refuse region regret regular reject relax release relief rely remain remember remind remove render renew rent reopen repair repeat replace report require rescue resemble resist resource response result retire retreat return reunion reveal review reward rhythm rib ribbon rice rich ride ridge rifle right rigid ring riot ripple risk ritual rival river road roast robot robust rocket romance roof rookie room rose rotate rough round route royal rubber rude rug rule run runway rural sad saddle sadness safe sail salad salmon salon salt salute same sample sand satisfy satoshi sauce sausage save say scale scan scare scatter scene scheme school science scissors scorpion scout scrap screen script scrub sea search season seat second secret section security seed seek segment select sell seminar senior sense sentence series service session settle setup seven shadow shaft shallow share shed shell sheriff shield shift shine ship shiver shock shoe shoot shop short shoulder shove shrimp shrug shuffle shy sibling sick side siege sight sign silent silk silly silver similar simple since sing siren sister situate six size skate sketch ski skill skin skirt skull slab slam sleep slender slice slide slight slim slogan slot slow slush small smart smile smoke smooth snack snake snap sniff snow soap soccer social sock soda soft solar soldier solid solution solve someone song soon sorry sort soul sound soup source south space spare spatial spawn speak special speed spell spend sphere spice spider spike spin spirit split spoil sponsor spoon sport spot spray spread spring spy square squeeze squirrel stable stadium staff stage stairs stamp stand start state stay steak steel stem step stereo stick still sting stock stomach stone stool story stove strategy street strike strong struggle student stuff stumble style subject submit subway success such sudden suffer sugar suggest suit summer sun sunny sunset super supply supreme sure surface surge surprise surround survey suspect sustain swallow swamp swap swarm swear sweet swift swim swing switch sword symbol symptom syrup system table tackle tag tail talent talk tank tape target task taste tattoo taxi teach team tell ten tenant tennis tent term test text thank that theme then theory there they thing this thought three thrive throw thumb thunder ticket tide tiger tilt timber time tiny tip tired tissue title toast tobacco today toddler toe together toilet token tomato tomorrow tone tongue tonight tool tooth top topic topple torch tornado tortoise toss total tourist toward tower town toy track trade traffic tragic train transfer trap trash travel tray treat tree trend trial tribe trick trigger trim trip trophy trouble truck true truly trumpet trust truth try tube tuition tumble tuna tunnel turkey turn turtle twelve twenty twice twin twist two type typical ugly umbrella unable unaware uncle uncover under undo unfair unfold unhappy uniform unique unit universe unknown unlock until unusual unveil update upgrade uphold upon upper upset urban urge usage use used useful useless usual utility vacant vacuum vague valid valley valve van vanish vapor various vast vault vehicle velvet vendor venture venue verb verify version very vessel veteran viable vibrant vicious victory video view village vintage violin virtual virus visa visit visual vital vivid vocal voice void volcano volume vote voyage wage wagon wait walk wall walnut want warfare warm warrior wash wasp waste water wave way wealth weapon wear weasel weather web wedding weekend weird welcome west wet whale what wheat wheel when where whip whisper wide width wife wild will win window wine wing wink winner winter wire wisdom wise wish witness wolf woman wonder wood wool word work world worry worth wrap wreck wrestle wrist write wrong yard year yellow you young youth zebra zero zone zoo".split(" ");

// src/lib/scan/wallet.ts
var sha256 = (b) => createHash("sha256").update(b).digest(), B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz", B58_MAP = new Map([...B58].map((c, i) => [c, i]));
function base58Decode(s) {
  let n2 = 0n;
  for (let c of s) {
    let v = B58_MAP.get(c);
    if (v === void 0) return null;
    n2 = n2 * 58n + BigInt(v);
  }
  let bytes = [];
  for (; n2 > 0n; )
    bytes.unshift(Number(n2 & 0xffn)), n2 >>= 8n;
  for (let c of s) {
    if (c !== "1") break;
    bytes.unshift(0);
  }
  return Uint8Array.from(bytes);
}
function base58Check(s) {
  let b = base58Decode(s);
  if (!b || b.length < 5) return null;
  let payload = b.subarray(0, b.length - 4), sum = sha256(sha256(payload)).subarray(0, 4);
  for (let i = 0; i < 4; i++) if (sum[i] !== b[b.length - 4 + i]) return null;
  return payload;
}
var SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
function isSecp256k1Key(hex) {
  let h = hex.replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]{64}$/.test(h)) return !1;
  let n2 = BigInt("0x" + h);
  return n2 > 0n && n2 < SECP256K1_N;
}
function wifNetwork(s) {
  let p = base58Check(s);
  return !p || !(p.length === 33 || p.length === 34 && p[33] === 1) ? null : p[0] === 128 ? "mainnet" : p[0] === 239 ? "testnet" : null;
}
function isExtendedPrivateKey(s) {
  let p = base58Check(s);
  return !!p && p.length === 78 && p[45] === 0;
}
function isSolanaByteArray(s) {
  let nums = s.replace(/[[\]\s]/g, "").split(",");
  if (nums.length !== 64) return !1;
  let bytes = nums.map(Number);
  return bytes.every((b) => Number.isInteger(b) && b >= 0 && b <= 255) ? new Set(bytes).size > 16 : !1;
}
function isSolanaBase58Secret(s) {
  let b = base58Decode(s);
  return !!b && b.length === 64;
}
var WORD_INDEX = new Map(BIP39_ENGLISH.map((w, i) => [w, i])), PHRASE_LENGTHS = [24, 21, 18, 15, 12];
function isBip39Mnemonic(words2) {
  if (!PHRASE_LENGTHS.includes(words2.length)) return !1;
  let idx = words2.map((w) => WORD_INDEX.get(w));
  if (idx.some((i) => i === void 0)) return !1;
  let bits = "";
  for (let i of idx) bits += i.toString(2).padStart(11, "0");
  let csLen = words2.length / 3, entBits = bits.slice(0, bits.length - csLen), ent = new Uint8Array(entBits.length / 8);
  for (let i = 0; i < ent.length; i++) ent[i] = parseInt(entBits.slice(i * 8, i * 8 + 8), 2);
  return [...sha256(ent)].map((b) => b.toString(2).padStart(8, "0")).join("").slice(0, csLen) === bits.slice(bits.length - csLen);
}
function findMnemonic(text) {
  let words2 = text.trim().split(/\s+/);
  for (let len of PHRASE_LENGTHS)
    for (let i = 0; i + len <= words2.length; i++) {
      let w = words2.slice(i, i + len);
      if (isBip39Mnemonic(w)) return w.join(" ");
    }
  return null;
}
var EVM_KEY_NAME = String.raw`(?:priv(?:ate)?[_-]?key|pk|deployer[_-]?key|signer[_-]?key|wallet[_-]?key|eth(?:ereum)?[_-]?key|evm[_-]?key|owner[_-]?key|account[_-]?key|secret[_-]?key|mnemonic)`, WALLET_RULES = [
  {
    id: "seed-phrase",
    name: "Crypto seed phrase (BIP39)",
    re: /\b((?:[a-z]{3,8}[ \t]+){11,23}[a-z]{3,8})\b/,
    check: (v) => findMnemonic(v) !== null
  },
  {
    id: "evm-private-key",
    name: "Ethereum / EVM private key",
    re: new RegExp(String.raw`${EVM_KEY_NAME}["']?\s*[:=]\s*["']?(?:0x)?([0-9a-fA-F]{64})\b`, "i"),
    check: isSecp256k1Key
  },
  {
    id: "bitcoin-wif",
    name: "Bitcoin private key (WIF)",
    re: /\b([5KL9c][1-9A-HJ-NP-Za-km-z]{50,51})\b/,
    check: (v) => wifNetwork(v) !== null
  },
  {
    id: "bitcoin-xprv",
    name: "Bitcoin extended private key",
    re: /\b([xtyzuv]prv[1-9A-HJ-NP-Za-km-z]{100,112})\b/,
    check: isExtendedPrivateKey
  },
  {
    id: "solana-keypair",
    name: "Solana keypair",
    re: /(\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\])/,
    check: isSolanaByteArray
  },
  {
    id: "solana-secret-key",
    name: "Solana private key",
    re: /(?:sol(?:ana)?[_-]?(?:priv(?:ate)?[_-]?|secret[_-]?)?key|secret[_-]?key|priv(?:ate)?[_-]?key|keypair)["']?\s*[:=]\s*["']?([1-9A-HJ-NP-Za-km-z]{86,88})\b/i,
    check: isSolanaBase58Secret
  }
], WALLET_RULE_IDS = new Set(WALLET_RULES.map((r) => r.id));

// src/lib/scan/rules.ts
function fromDetect(id) {
  let r = DETECT_RULES.find((x) => x.scan?.id === id);
  if (!r?.scan || !r.values?.[0]) throw new Error(`scan rule ${id} is missing from the detection rules`);
  return { id, name: r.scan.name, re: r.values[0] };
}
var RULES = [
  fromDetect("openai"),
  fromDetect("anthropic"),
  fromDetect("openrouter"),
  fromDetect("gemini"),
  fromDetect("aws-access-key"),
  { id: "aws-secret-key", name: "AWS secret access key", re: /aws.{0,20}(?:secret|private).{0,20}['"=:\s]([A-Za-z0-9/+=]{40})\b/i, group: 1, entropy: 4.3 },
  fromDetect("github-pat"),
  fromDetect("gitlab-pat"),
  fromDetect("stripe"),
  fromDetect("slack-token"),
  fromDetect("slack-webhook"),
  fromDetect("twilio"),
  fromDetect("sendgrid"),
  fromDetect("resend"),
  fromDetect("mailgun"),
  { id: "datadog", name: "Datadog API key", re: /(?:dd|datadog).{0,20}(?:api|app).{0,10}['"=:\s]([a-f0-9]{32,40})\b/i, group: 1, entropy: 3.2 },
  { id: "cloudflare", name: "Cloudflare API token", re: /(?:cloudflare|cf).{0,20}(?:token|key).{0,10}['"=:\s]([A-Za-z0-9_-]{40})\b/i, group: 1, entropy: 4 },
  fromDetect("supabase"),
  fromDetect("npm"),
  fromDetect("pypi"),
  fromDetect("huggingface"),
  { id: "private-key", name: "Private key", re: /(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)/ },
  { id: "jwt", name: "JSON Web Token", re: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,})\b/ },
  { id: "db-url", name: "Database URL with password", re: /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)s?:\/\/[^:\s/@]+:([^@\s]{6,})@[^\s'"]+)/, group: 1 },
  { id: "keysquid", name: "Keysquid credential", re: /\b((?:kw|r8)[aitg]_[A-Za-z0-9_.-]{30,})\b/ },
  // kwa_/kwi_/kwt_ tokens; r8…_ from before the rename
  ...WALLET_RULES,
  {
    id: "generic",
    name: "Generic secret assignment",
    re: /\b(?:api[_-]?key|secret|token|passw(?:or)?d|client[_-]?secret|access[_-]?key)\b["']?\s*[:=]\s*["']([A-Za-z0-9_\-+/=.]{20,})["']/i,
    group: 1,
    entropy: 4.2
  }
];
function entropy(s) {
  let f = /* @__PURE__ */ new Map();
  for (let ch of s) f.set(ch, (f.get(ch) ?? 0) + 1);
  let h = 0;
  for (let n2 of f.values()) {
    let p = n2 / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}
var PLACEHOLDER = /^(?:x+|\*+|0+|your[_-]|changeme|example|placeholder|dummy|test|<.*>|\$\{.*\}|xxx)/i;
function identify(value) {
  return { hint: value.length <= 8 ? "\u2022\u2022\u2022\u2022" : `\u2022\u2022\u2022\u2022${value.slice(-4)}`, fp: createHash2("sha256").update(value).digest("hex").slice(0, 32) };
}
function scanText(text, opts = {}) {
  let out = [];
  return text.split(/\r?\n/).forEach((line, i) => {
    if (!(line.length > 4e3 || /keysquid:ignore|gitleaks:allow/.test(line)))
      for (let r of RULES) {
        let m = r.re.exec(line);
        if (!m) continue;
        let value = m[r.group ?? 1] ?? m[0];
        if (!(!r.check && PLACEHOLDER.test(value)) && !(r.entropy && entropy(value) < r.entropy) && !(r.check && !r.check(value)) && (out.push({ rule: r.id, name: r.name, line: i + 1, column: (m.index ?? 0) + 1, redacted: redactValue(value), ...opts.identify ? identify(value) : {} }), r.id !== "generic"))
          break;
      }
  }), out.filter((f, _, all) => f.rule !== "generic" || !all.some((g) => g.line === f.line && g.rule !== "generic"));
}
function redactValue(v) {
  return v.length <= 8 ? "****" : `${v.slice(0, 4)}\u2026${v.slice(-2)} (${v.length} chars)`;
}

// src/lib/secrets/dotenv.ts
function parseDotenv(text) {
  let out = [], lines = text.replace(/\r\n?/g, `
`).split(`
`);
  for (let i = 0; i < lines.length; i++) {
    let line = lines[i].trim();
    if (!line || line.startsWith("#")) continue;
    let m = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*[=:]\s*(.*)$/.exec(line);
    if (!m) continue;
    let v = m[2];
    if (v.startsWith('"')) {
      let buf = v.slice(1);
      for (; !/(^|[^\\])"\s*(#.*)?$/.test(buf) && i + 1 < lines.length; ) buf += `
` + lines[++i];
      buf = buf.replace(/"\s*(#.*)?$/, ""), v = buf.replace(/\\n/g, `
`).replace(/\\"/g, '"').replace(/\\\\/g, "\\");
    } else v.startsWith("'") ? v = v.slice(1).replace(/'\s*(#.*)?$/, "") : v = v.replace(/\s+#.*$/, "").trim();
    out.push({ key: m[1], value: v });
  }
  return out;
}

// src/lib/secrets/op-refs.ts
var OP_REF = /^op:\/\/[^/\s]+\/[^/\s]+(?:\/[^/\s]+){1,2}(?:\?[\w=&.-]+)?$/, isOpRef = (v) => OP_REF.test(v.trim());
function resolveOpRefs(vars, read2) {
  let cache = /* @__PURE__ */ new Map();
  return vars.map((v) => {
    let ref = v.value.trim();
    if (!isOpRef(ref)) return v;
    if (!cache.has(ref))
      try {
        cache.set(ref, read2(ref));
      } catch (e) {
        let msg = e.code === "ENOENT" ? "the 1Password CLI (op) isn't installed or isn't on PATH" : "op read failed (sign in with `op signin`, or set OP_SERVICE_ACCOUNT_TOKEN)";
        throw new Error(`${v.key} is a 1Password reference, but ${msg}.`);
      }
    return { key: v.key, value: cache.get(ref) };
  });
}

// cli/review/index.ts
import { execFileSync as execFileSync3 } from "node:child_process";
import { existsSync as existsSync2, readFileSync as readFileSync2 } from "node:fs";
import { join as join2 } from "node:path";

// cli/review/diff.ts
function parseDiff(diff) {
  let files = [], cur = null, hunk = null, oldNo = 0, newNo = 0, unquote = (p) => p.startsWith('"') ? JSON.parse(p) : p, strip = (p) => unquote(p).replace(/^[ab]\//, "");
  for (let raw of diff.replace(/\r?\n$/, "").split(/\r?\n/)) {
    if (raw.startsWith("diff --git ")) {
      let m = /^diff --git (\S+|"[^"]+") (\S+|"[^"]+")$/.exec(raw);
      cur = { path: m ? strip(m[2]) : raw.slice(11), status: "modified", binary: !1, hunks: [] }, m && strip(m[1]) !== strip(m[2]) && (cur.oldPath = strip(m[1])), files.push(cur), hunk = null;
      continue;
    }
    if (!cur) continue;
    if (!hunk) {
      if (raw.startsWith("new file mode")) cur.status = "added";
      else if (raw.startsWith("deleted file mode")) cur.status = "deleted";
      else if (raw.startsWith("rename from "))
        cur.status = "renamed", cur.oldPath = raw.slice(12);
      else if (raw.startsWith("rename to ")) cur.path = raw.slice(10);
      else if (raw.startsWith("Binary files ") || raw.startsWith("GIT binary patch")) cur.binary = !0;
      else if (raw.startsWith("+++ ")) {
        let p = raw.slice(4);
        p !== "/dev/null" && (cur.path = strip(p));
      }
    }
    let h = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$/.exec(raw);
    if (h) {
      oldNo = Number(h[1]), newNo = Number(h[2]), hunk = { oldStart: oldNo, newStart: newNo, header: h[3].trim(), lines: [] }, cur.hunks.push(hunk);
      continue;
    }
    hunk && (raw.startsWith("+") ? hunk.lines.push({ kind: "add", text: raw.slice(1), newLine: newNo++ }) : raw.startsWith("-") ? hunk.lines.push({ kind: "del", text: raw.slice(1), oldLine: oldNo++ }) : raw.startsWith(" ") ? hunk.lines.push({ kind: "ctx", text: raw.slice(1), oldLine: oldNo++, newLine: newNo++ }) : raw === "" && hunk.lines.push({ kind: "ctx", text: "", oldLine: oldNo++, newLine: newNo++ }));
  }
  return files;
}
function commentableLines(f) {
  let s = /* @__PURE__ */ new Set();
  for (let h of f.hunks) for (let l of h.lines) l.newLine !== void 0 && s.add(l.newLine);
  return s;
}
function addedLines(f) {
  let out = [];
  for (let h of f.hunks) for (let l of h.lines) l.kind === "add" && out.push({ line: l.newLine, text: l.text });
  return out;
}
var changedLineCount = (f) => f.hunks.reduce((n2, h) => n2 + h.lines.filter((l) => l.kind !== "ctx").length, 0);
function renderFileDiff(f, maxLines = 1500) {
  let head = `### ${f.path}${f.oldPath && f.oldPath !== f.path ? ` (renamed from ${f.oldPath})` : ""} [${f.status}]`;
  if (f.binary) return `${head}
(binary file, not shown)`;
  let out = [head], n2 = 0;
  for (let h of f.hunks) {
    out.push(`@@ ${h.header}`.trimEnd());
    for (let l of h.lines) {
      if (++n2 > maxLines)
        return out.push(`\u2026 (${changedLineCount(f)} changed lines in this file; the rest is cut, read the file for more)`), out.join(`
`);
      l.kind === "del" ? out.push(`     - ${l.text}`) : out.push(`${String(l.newLine).padStart(5)} ${l.kind === "add" ? "+" : " "} ${l.text}`);
    }
  }
  return out.join(`
`);
}

// cli/review/format.ts
import { createHash as createHash3 } from "node:crypto";
var SUMMARY_MARK = "<!-- keysquid-review:summary -->", findingKey = (f) => createHash3("sha256").update(`${f.file}
${f.category}
${f.title.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim()}`).digest("hex").slice(0, 16), commentMark = (f) => `<!-- keysquid-review:${findingKey(f)} -->`, LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low" }, CAT = { security: "security", bug: "bug", secret: "leaked secret", reliability: "reliability", performance: "performance" };
function confidence(found) {
  return found.some((f) => f.severity === "critical") ? 1 : found.some((f) => f.severity === "high") ? 2 : found.some((f) => f.severity === "medium") ? 3 : found.length ? 4 : 5;
}
function inlineBody(f, mixed) {
  let parts = [`**${LABEL[f.severity]} \xB7 ${CAT[f.category] ?? f.category}**: ${f.title}`, "", f.body];
  f.suggestion && f.origin === "agent" && parts.push("", "```suggestion", f.suggestion.replace(/\n$/, ""), "```");
  let how = f.origin === "packages" ? "looked up at OSV.dev, the open list of known holes" : f.origin === "scan" ? "found by the secret scanner" : f.verified === "real" ? mixed ? "confirmed by a second model from another provider" : "confirmed by a second review pass" : "flagged with high confidence";
  return parts.push("", `<sub>Squidbot \xB7 ${how}</sub>`, commentMark(f)), parts.join(`
`);
}
var cell = (s) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");
function summaryBody(r, opts) {
  let all = [...r.findings, ...r.overflow], score = confidence(all), head = all.length === 0 ? "No problems found." : `${all.length} problem${all.length === 1 ? "" : "s"} worth fixing${all.some((f) => f.severity === "critical") ? ", including critical ones" : ""}.`, lines = [SUMMARY_MARK, "### Squidbot", "", `${head} **Confidence to merge: ${score}/5**`];
  if (all.length) {
    lines.push("", "| Severity | Problem | Where |", "|---|---|---|");
    for (let f of all) lines.push(`| ${LABEL[f.severity]} | ${cell(f.title)} | \`${cell(f.file)}:${f.line}\` |`);
  }
  if (opts.notInline.length) {
    lines.push("", "<details><summary>Details for problems outside the changed lines</summary>", "");
    for (let f of opts.notInline) lines.push(`**${LABEL[f.severity]}: ${f.title}** (\`${f.file}:${f.line}\`)`, "", f.body, "");
    lines.push("</details>");
  }
  let s = r.stats;
  return lines.push(
    "",
    "<details><summary>How this was reviewed</summary>",
    "",
    `- ${s.reviewedFiles} of ${s.files} changed files, ${s.changedLines} changed lines${s.skipped.length ? ` (skipped: ${s.skipped.slice(0, 8).map((p) => `\`${p}\``).join(", ")}${s.skipped.length > 8 ? "\u2026" : ""})` : ""}`,
    `- ${s.hypotheses} hypotheses checked by ${s.agents} review agents, ${s.verified} findings re-checked by ${s.mixedModels ? "a model from another provider" : "a second pass"}, ${r.dropped} dropped as not real`,
    `- Models: ${opts.models}`,
    `- Secrets hidden from the model: ${s.redactions}. Files like .env and private keys are never read.`,
    ...s.budgetHit ? ["- The token budget ran out before every check finished; raise `max-tokens` for a deeper review."] : [],
    ...opts.reported ? [`- ${opts.reported}`] : [],
    "",
    "</details>",
    "",
    "<sub>Squidbot by Keysquid. Reviewed in your own CI with your own model key; your code is never sent to Keysquid.</sub>"
  ), lines.join(`
`);
}
function terminalReport(r) {
  let all = [...r.findings, ...r.overflow];
  return all.length ? all.map((f) => `${LABEL[f.severity].toUpperCase().padEnd(8)} ${f.file}:${f.line}  ${f.title}
         ${f.body.replace(/\n/g, `
         `)}
`).join(`
`) + `
${all.length} problem(s). Confidence to merge: ${confidence(all)}/5
` : `No problems found.
`;
}

// cli/review/github.ts
var GitHub = class {
  constructor(token, api2 = "https://api.github.com", f = fetch) {
    this.token = token;
    this.api = api2;
    this.f = f;
  }
  token;
  api;
  f;
  async req(method, path, body) {
    let res = await this.f(`${this.api.replace(/\/$/, "")}${path}`, {
      method,
      headers: { authorization: `Bearer ${this.token}`, accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28", ...body ? { "content-type": "application/json" } : {} },
      body: body ? JSON.stringify(body) : void 0,
      signal: AbortSignal.timeout(3e4)
    }), text = await res.text(), data = text;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
    }
    return { ok: res.ok, status: res.status, data };
  }
  async list(path, pages = 5) {
    let out = [];
    for (let p = 1; p <= pages; p++) {
      let r = await this.req("GET", `${path}${path.includes("?") ? "&" : "?"}per_page=100&page=${p}`);
      if (!r.ok || !Array.isArray(r.data) || (out.push(...r.data), r.data.length < 100)) break;
    }
    return out;
  }
};
function prFromEvent(event, repository) {
  let pr = (event ?? {}).pull_request, [owner, repo] = (repository ?? "").split("/");
  return !pr?.number || !pr.head?.sha || !pr.base?.sha || !owner || !repo ? null : { owner, repo, number: pr.number, headSha: pr.head.sha, baseSha: pr.base.sha, title: pr.title ?? void 0, body: pr.body ?? void 0 };
}
async function postReview(gh, pr, files, r, models, reported) {
  let base = `/repos/${pr.owner}/${pr.repo}`, existing = await gh.list(`${base}/pulls/${pr.number}/comments`), seen = new Set(existing.map((c) => /<!-- keysquid-review:([a-f0-9]{16}) -->/.exec(c.body ?? "")?.[1]).filter(Boolean)), byPath = new Map(files.map((f) => [f.path, commentableLines(f)])), inline = [], notInline = [], dup = 0;
  for (let f of r.findings) {
    let lines = byPath.get(f.file);
    if (!(!!lines && lines.has(f.line) && (!f.endLine || lines.has(f.endLine)))) {
      notInline.push(f);
      continue;
    }
    if (seen.has(findingKey(f))) {
      dup++;
      continue;
    }
    inline.push(f);
  }
  let toComment = (f) => ({
    path: f.file,
    side: "RIGHT",
    line: f.endLine ?? f.line,
    ...f.endLine && f.endLine > f.line ? { start_line: f.line, start_side: "RIGHT" } : {},
    body: inlineBody(f, r.stats.mixedModels)
  }), posted = 0;
  if (inline.length) {
    let res = await gh.req("POST", `${base}/pulls/${pr.number}/reviews`, { commit_id: pr.headSha, event: "COMMENT", body: "", comments: inline.map(toComment) });
    if (!res.ok && res.status === 422)
      for (let f of inline)
        (await gh.req("POST", `${base}/pulls/${pr.number}/comments`, { commit_id: pr.headSha, ...toComment(f) })).ok ? posted++ : notInline.push(f);
    else if (res.ok) posted = inline.length;
    else throw new Error(`GitHub refused the review (${res.status}). Does the workflow have "pull-requests: write"?`);
  }
  let summary = summaryBody(r, { notInline, models, reported }), mine = (await gh.list(`${base}/issues/${pr.number}/comments`)).find((c) => (c.body ?? "").includes(SUMMARY_MARK)), s = mine ? await gh.req("PATCH", `${base}/issues/comments/${mine.id}`, { body: summary }) : await gh.req("POST", `${base}/issues/${pr.number}/comments`, { body: summary });
  if (!s.ok) throw new Error(`GitHub refused the summary comment (${s.status}).`);
  return { inline: posted, skippedDuplicates: dup, summaryUrl: s.data?.html_url };
}

// cli/review/model.ts
var ModelError = class extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
  status;
};
async function post(f, url, headers, body, label) {
  let wait = 2e3;
  for (let attempt = 0; ; attempt++) {
    let res;
    try {
      res = await f(url, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body), signal: AbortSignal.timeout(18e4) });
    } catch (e) {
      if (attempt >= 4) throw new ModelError(`${label}: ${e.message}`);
      await sleep(wait), wait *= 2;
      continue;
    }
    let text = await res.text();
    if (res.ok)
      try {
        return JSON.parse(text);
      } catch {
        throw new ModelError(`${label}: unreadable response`);
      }
    if ((res.status === 429 || res.status >= 500) && attempt < 5) {
      let ra = Number(res.headers.get("retry-after"));
      await sleep(Number.isFinite(ra) && ra > 0 ? Math.min(ra * 1e3, 6e4) : wait), wait = Math.min(wait * 2, 6e4);
      continue;
    }
    let msg = text.slice(0, 300);
    try {
      msg = JSON.parse(text).error?.message ?? msg;
    } catch {
    }
    throw new ModelError(`${label} ${res.status}: ${msg}`, res.status);
  }
}
var sleep = (ms) => new Promise((r) => setTimeout(r, ms)), AnthropicClient = class {
  constructor(model, key2, f = fetch, base = process.env.ANTHROPIC_BASE_URL ?? "https://api.anthropic.com") {
    this.model = model;
    this.key = key2;
    this.f = f;
    this.base = base;
  }
  model;
  key;
  f;
  base;
  provider = "anthropic";
  async turn(req) {
    let messages = [];
    for (let m of req.messages)
      if (m.role === "user") messages.push({ role: "user", content: m.prefix ? [{ type: "text", text: m.prefix, cache_control: { type: "ephemeral" } }, { type: "text", text: m.text }] : [{ type: "text", text: m.text }] });
      else if (m.role === "assistant") {
        let content = [];
        m.text && content.push({ type: "text", text: m.text });
        for (let c of m.toolCalls) content.push({ type: "tool_use", id: c.id, name: c.name, input: c.input });
        messages.push({ role: "assistant", content: content.length ? content : [{ type: "text", text: "(no text)" }] });
      } else messages.push({ role: "user", content: m.results.map((r) => ({ type: "tool_result", tool_use_id: r.id, content: r.output })) });
    let body = {
      model: this.model,
      max_tokens: req.maxTokens ?? 4096,
      system: [{ type: "text", text: req.system, cache_control: { type: "ephemeral" } }],
      messages
    };
    req.tools?.length && (body.tools = req.tools.map((t) => ({ name: t.name, description: t.description, input_schema: t.parameters })));
    let j = await post(this.f, `${this.base.replace(/\/$/, "")}/v1/messages`, { "x-api-key": this.key, "anthropic-version": "2023-06-01" }, body, `Anthropic (${this.model})`), text = (j.content ?? []).filter((c) => c.type === "text").map((c) => c.text).join(`
`), toolCalls = (j.content ?? []).filter((c) => c.type === "tool_use").map((c) => ({ id: c.id, name: c.name, input: c.input ?? {} })), u = j.usage ?? {};
    return { text, toolCalls, usage: { input: (u.input_tokens ?? 0) + (u.cache_creation_input_tokens ?? 0) + (u.cache_read_input_tokens ?? 0), output: u.output_tokens ?? 0, cached: u.cache_read_input_tokens ?? 0 } };
  }
}, OpenAIClient = class {
  constructor(model, key2, f = fetch, base = process.env.OPENAI_BASE_URL ?? "https://api.openai.com") {
    this.model = model;
    this.key = key2;
    this.f = f;
    this.base = base;
  }
  model;
  key;
  f;
  base;
  provider = "openai";
  async turn(req) {
    let input = [];
    for (let m of req.messages)
      if (m.role === "user") input.push({ role: "user", content: [{ type: "input_text", text: m.prefix ? `${m.prefix}

${m.text}` : m.text }] });
      else if (m.role === "assistant")
        if (Array.isArray(m.raw)) input.push(...m.raw);
        else {
          m.text && input.push({ role: "assistant", content: [{ type: "output_text", text: m.text }] });
          for (let c of m.toolCalls) input.push({ type: "function_call", call_id: c.id, name: c.name, arguments: JSON.stringify(c.input) });
        }
      else for (let r of m.results) input.push({ type: "function_call_output", call_id: r.id, output: r.output });
    let body = { model: this.model, instructions: req.system, input, max_output_tokens: req.maxTokens ?? 4096, store: !1 };
    req.tools?.length && (body.tools = req.tools.map((t) => ({ type: "function", name: t.name, description: t.description, parameters: t.parameters })));
    let j = await post(this.f, `${this.base.replace(/\/$/, "")}/v1/responses`, { authorization: `Bearer ${this.key}` }, body, `OpenAI (${this.model})`), out = j.output ?? [], text = "", toolCalls = [];
    for (let o of out)
      if (o.type === "message") text += (o.content ?? []).filter((c) => c.type === "output_text").map((c) => c.text ?? "").join("");
      else if (o.type === "function_call") {
        let fc = o, args = {};
        try {
          args = JSON.parse(fc.arguments || "{}");
        } catch {
          args = {};
        }
        toolCalls.push({ id: fc.call_id, name: fc.name, input: args });
      }
    let u = j.usage ?? {};
    return { text, toolCalls, usage: { input: u.input_tokens ?? 0, output: u.output_tokens ?? 0, cached: u.input_tokens_details?.cached_tokens ?? 0 }, raw: out };
  }
}, DEFAULT_MODELS = {
  anthropic: { main: "claude-sonnet-5-5", fast: "claude-haiku-5-5" },
  openai: { main: "gpt-6.2-sol", fast: "gpt-6.2-sol" }
};
function modelsFromEnv(env, opts = {}, f = fetch) {
  let ak = env.ANTHROPIC_API_KEY?.trim(), ok = env.OPENAI_API_KEY?.trim();
  if (!ak && !ok) throw new ModelError("Set ANTHROPIC_API_KEY or OPENAI_API_KEY (your own key; Keysquid never sees your code).");
  let want = (opts.provider ?? env.KEYSQUID_REVIEW_PROVIDER ?? "").toLowerCase(), primary = want === "openai" && ok ? "openai" : want === "anthropic" && ak || ak ? "anthropic" : "openai", mk = (p, m) => p === "anthropic" ? new AnthropicClient(m, ak, f) : new OpenAIClient(m, ok, f), mainName = opts.model ?? env.KEYSQUID_REVIEW_MODEL ?? DEFAULT_MODELS[primary].main, fastName = env.KEYSQUID_REVIEW_FAST_MODEL ?? DEFAULT_MODELS[primary].fast, other = primary === "anthropic" ? "openai" : "anthropic", hasOther = other === "anthropic" ? !!ak : !!ok, verifyName = env.KEYSQUID_REVIEW_VERIFY_MODEL ?? (hasOther ? DEFAULT_MODELS[other].main : mainName);
  return { main: mk(primary, mainName), fast: mk(primary, fastName), verify: mk(hasOther ? other : primary, verifyName), mixed: hasOther };
}

// cli/review/tools.ts
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import { isAbsolute, normalize, relative, resolve } from "node:path";

// cli/review/redact.ts
var PLACEHOLDER_OK = /^(?:\[REDACTED:[^\]]+\])$/;
function redactSecrets(text) {
  let count = 0, lines = text.split(`
`);
  for (let i = 0; i < lines.length; i++) {
    let line = lines[i];
    if (line.length > 2e4) {
      lines[i] = "[line too long, left out]";
      continue;
    }
    for (let r of RULES)
      for (let guard = 0; guard < 20; guard++) {
        let m = r.re.exec(line);
        if (!m) break;
        let value = m[r.group ?? 1] ?? m[0];
        if (!value || PLACEHOLDER_OK.test(value) || r.entropy && entropyOf(value) < r.entropy || r.check && !r.check(value)) break;
        let at = line.indexOf(value, m.index ?? 0);
        if (at < 0) break;
        line = `${line.slice(0, at)}[REDACTED:${r.id}]${line.slice(at + value.length)}`, count++;
      }
    lines[i] = line;
  }
  return { text: lines.join(`
`), count };
}
function entropyOf(s) {
  let freq = /* @__PURE__ */ new Map();
  for (let ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let e = 0;
  for (let n2 of freq.values()) {
    let p = n2 / s.length;
    e -= p * Math.log2(p);
  }
  return e;
}
var SENSITIVE_NAME = /(^|\/)(\.env(\..*)?|\.envrc|\.npmrc|\.pypirc|\.netrc|\.git-credentials|credentials(\.json)?|secrets?\.(json|ya?ml|toml)|id_(rsa|dsa|ecdsa|ed25519)(\.pub)?|.*\.(pem|key|p12|pfx|jks|keystore|kdbx|ovpn))$/i, ALLOWED_ENV_TEMPLATES = /(^|\/)\.env\.(example|sample|template|dist|defaults)$/i;
function isSensitivePath(path) {
  let p = path.replace(/\\/g, "/");
  return ALLOWED_ENV_TEMPLATES.test(p) ? !1 : SENSITIVE_NAME.test(p) || /(^|\/)\.git(\/|$)/.test(p) || /(^|\/)\.ssh\//.test(p);
}

// cli/review/tools.ts
var MAX_READ_LINES = 400, MAX_OUTPUT = 24e3, REPO_TOOLS = [
  {
    name: "read_file",
    description: "Read part of a file in the repository, with line numbers. Use version 'base' to read it as it was before this pull request.",
    parameters: { type: "object", properties: { path: { type: "string" }, start_line: { type: "integer", minimum: 1 }, end_line: { type: "integer", minimum: 1 }, version: { type: "string", enum: ["head", "base"] } }, required: ["path"] }
  },
  {
    name: "search_code",
    description: "Search the repository for a regular expression (git grep). Returns file:line:text matches. Narrow it with a path glob like 'src/**/*.ts'.",
    parameters: { type: "object", properties: { pattern: { type: "string" }, path_glob: { type: "string" }, fixed_string: { type: "boolean" } }, required: ["pattern"] }
  },
  {
    name: "find_references",
    description: "Find every place a function, class, variable or route name is used (whole-word match).",
    parameters: { type: "object", properties: { symbol: { type: "string" }, path_glob: { type: "string" } }, required: ["symbol"] }
  },
  {
    name: "list_files",
    description: "List the files under a folder of the repository.",
    parameters: { type: "object", properties: { dir: { type: "string" } }, required: [] }
  },
  {
    name: "file_history",
    description: "The last commits that touched a file (hash, date, subject). Helps tell intentional behaviour from a regression.",
    parameters: { type: "object", properties: { path: { type: "string" } }, required: ["path"] }
  }
];
function git(ctx, args, allowFail = !1) {
  try {
    return execFileSync("git", args, { cwd: ctx.root, encoding: "utf8", maxBuffer: 32 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"], timeout: 3e4 });
  } catch (e) {
    let out = e.stdout;
    if (allowFail) return typeof out == "string" ? out : "";
    throw e;
  }
}
function safePath(ctx, p) {
  if (typeof p != "string" || !p.trim() || p.includes("\0")) return null;
  let clean = p.trim().replace(/^\.\//, "").replace(/\\/g, "/"), abs = isAbsolute(clean) ? normalize(clean) : resolve(ctx.root, clean), rel = relative(ctx.root, abs).replace(/\\/g, "/");
  return !rel || rel.startsWith("..") || isAbsolute(rel) || isSensitivePath(rel) ? null : rel;
}
var clip = (s) => s.length > MAX_OUTPUT ? `${s.slice(0, MAX_OUTPUT)}
\u2026 (cut: output too long, narrow the request)` : s, glob = (g) => typeof g == "string" && g.trim() && !g.includes("..") ? [`:(glob)${g.trim()}`] : [], filterSensitive = (out) => out.split(`
`).filter((l) => {
  let f = l.split(":")[0] ?? "";
  return f && !isSensitivePath(f);
}).map((l) => l.length > 300 ? `${l.slice(0, 300)}\u2026` : l);
function runTool(ctx, name, input) {
  try {
    switch (name) {
      case "read_file": {
        let path = safePath(ctx, input.path);
        if (!path) return "Not allowed: that path is outside the repository or is a file that usually holds secrets (.env, keys, credentials).";
        let text;
        if (input.version === "base")
          try {
            text = git(ctx, ["show", `${ctx.base}:${path}`]);
          } catch {
            return `${path} did not exist before this pull request.`;
          }
        else {
          let abs = resolve(ctx.root, path);
          if (!existsSync(abs)) return `${path} does not exist (in this version). Use list_files or search_code to find the right path.`;
          let st = statSync(abs);
          if (st.isDirectory()) return `${path} is a folder; use list_files.`;
          if (st.size > 2e6) return `${path} is too large to read (${st.size} bytes).`;
          text = readFileSync(abs, "utf8");
        }
        if (/\u0000/.test(text.slice(0, 8e3))) return `${path} is a binary file.`;
        let lines = text.split(`
`), start = Math.max(1, Math.floor(Number(input.start_line) || 1)), end = Math.min(lines.length, Math.max(start, Math.floor(Number(input.end_line) || start + MAX_READ_LINES - 1)), start + MAX_READ_LINES - 1), body = lines.slice(start - 1, end).map((l, i) => `${String(start + i).padStart(5)}  ${l.length > 500 ? `${l.slice(0, 500)}\u2026` : l}`).join(`
`), more = end < lines.length ? `
\u2026 (${lines.length} lines in total; ask for start_line ${end + 1} to read on)` : "";
        return clip(redactSecrets(`${path} lines ${start}-${end}:
${body}${more}`).text);
      }
      case "search_code":
      case "find_references": {
        let raw = String(name === "find_references" ? input.symbol ?? "" : input.pattern ?? "").slice(0, 200);
        if (!raw.trim()) return "Give a pattern.";
        let args = ["grep", "-n", "-I", "--no-color", "--max-count=20"];
        name === "find_references" ? args.push("-w", "-F") : input.fixed_string ? args.push("-F") : args.push("-E"), args.push("-e", raw, "--", ...glob(input.path_glob));
        let out = git(ctx, args, !0), lines = filterSensitive(out).slice(0, 120);
        return lines.length ? clip(redactSecrets(lines.join(`
`) + (lines.length >= 120 ? `
\u2026 (more matches; narrow the search)` : "")).text) : "No matches.";
      }
      case "list_files": {
        let dir = input.dir ? safePath(ctx, input.dir) : "";
        if (dir === null) return "Not allowed.";
        let out = git(ctx, ["ls-files", "--", dir || "."], !0).split(`
`).filter((f) => f && !isSensitivePath(f));
        return out.length ? clip(out.slice(0, 400).join(`
`) + (out.length > 400 ? `
\u2026 (${out.length} files; list a narrower folder)` : "")) : "No files there.";
      }
      case "file_history": {
        let path = safePath(ctx, input.path);
        if (!path) return "Not allowed.";
        let out = git(ctx, ["log", "-n", "12", "--date=short", "--format=%h %ad %s", "--", path], !0).trim();
        return out ? clip(redactSecrets(out).text) : "No history for that file.";
      }
      default:
        return `Unknown tool ${name}.`;
    }
  } catch (e) {
    return `Tool failed: ${e.message.split(`
`)[0]}`;
  }
}

// cli/review/agent.ts
var newUsage = () => ({ input: 0, output: 0, cached: 0, calls: 0 }), overBudget = (b) => b.used.input + b.used.output * 4 > b.maxTokens;
async function runAgent(opts) {
  let tools = [...opts.useRepoTools === !1 ? [] : opts.tools ?? [], opts.submit], messages = [{ role: "user", text: opts.user, prefix: opts.prefix }], nudged = !1;
  for (let turn = 1; turn <= opts.maxTurns + 1; turn++) {
    if (overBudget(opts.budget)) return { value: null, turns: turn - 1, error: "token budget reached" };
    let last = turn > opts.maxTurns;
    last && messages.push({ role: "user", text: `You are out of steps. Call ${opts.submit.name} now with what you have established; leave out anything you could not confirm.` });
    let t;
    try {
      t = await opts.client.turn({ system: opts.system, messages, tools: last ? [opts.submit] : tools, maxTokens: opts.maxTokens ?? 4096 });
    } catch (e) {
      return { value: null, turns: turn, error: e.message };
    }
    opts.budget.used.input += t.usage.input, opts.budget.used.output += t.usage.output, opts.budget.used.cached += t.usage.cached, opts.budget.used.calls += 1, messages.push({ role: "assistant", text: t.text, toolCalls: t.toolCalls, raw: t.raw });
    let sub = t.toolCalls.find((c) => c.name === opts.submit.name);
    if (sub) {
      let v = opts.accept(sub.input);
      if (v !== null) return { value: v, turns: turn };
      if (last) return { value: null, turns: turn, error: "submitted an unusable answer" };
      messages.push({ role: "tool", results: t.toolCalls.map((c) => ({ id: c.id, output: c.id === sub.id ? `That answer doesn't match the ${opts.submit.name} format. Call it again with the required fields.` : "Skipped." })) });
      continue;
    }
    if (!t.toolCalls.length) {
      let parsed = extractJson(t.text);
      if (parsed) {
        let v = opts.accept(parsed);
        if (v !== null) return { value: v, turns: turn };
      }
      if (last || nudged) return { value: null, turns: turn, error: "no answer submitted" };
      nudged = !0, messages.push({ role: "user", text: `Use the tools to check the code, then call ${opts.submit.name} with your answer.` });
      continue;
    }
    let results = t.toolCalls.map((c) => ({ id: c.id, output: runTool(opts.ctx, c.name, c.input ?? {}) }));
    messages.push({ role: "tool", results });
  }
  return { value: null, turns: opts.maxTurns, error: "no answer submitted" };
}
function extractJson(text) {
  if (!text) return null;
  let candidates = [/```(?:json)?\s*([\s\S]*?)```/.exec(text)?.[1], text.slice(text.indexOf("{"), text.lastIndexOf("}") + 1)].filter((x) => !!x && x.trim().startsWith("{"));
  for (let c of candidates)
    try {
      let v = JSON.parse(c);
      if (v && typeof v == "object" && !Array.isArray(v)) return v;
    } catch {
    }
  return null;
}
async function pool(items, limit, fn) {
  let out = new Array(items.length), next = 0, workers = Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
    for (; next < items.length; ) {
      let i = next++;
      out[i] = await fn(items[i], i);
    }
  });
  return await Promise.all(workers), out;
}

// cli/review/prompts.ts
var SEVERITIES = ["critical", "high", "medium", "low"], CATEGORIES = ["security", "bug", "secret", "reliability", "performance"], PRINCIPLES = `You review a pull request the way a careful senior engineer and security reviewer would. You only report problems that would actually hurt: a bug that produces wrong behaviour, a crash, data loss or corruption, a security hole, a leaked or mishandled secret, a race, a resource leak, a serious performance regression.

Never report: style, naming, formatting, missing comments or docs, "consider adding tests", refactoring ideas, hypothetical issues you did not check, things the pull request did not change or make worse, or anything that only matters if other code were different from how it is.

Every finding must be checked against the code. Read the surrounding code, the callers of a changed function (find_references), and the definitions it relies on before you report. If the code already handles the case somewhere else, it is not a finding. A wrong report costs the team more than a missed nitpick.

Security things worth tracing end to end: missing or weakened authentication and authorization checks (including object-level access: can user A reach user B's data?), injection (SQL, shell, template, HTML/XSS, LDAP, NoSQL), SSRF, path traversal, unsafe deserialization, open redirects, CSRF on state-changing routes, secrets or tokens written to logs, responses or URLs, weak or misused cryptography (static IVs, ECB, MD5/SHA1 for passwords, non-constant-time compares of secrets, Math.random for tokens), disabled TLS verification, permissive CORS with credentials, mass assignment, and webhook handlers that don't verify signatures or aren't idempotent.

Correctness things worth tracing: broken contracts with callers, null/undefined paths, off-by-one and boundary errors, wrong comparisons or inverted conditions, missing await / unhandled promise, error paths that swallow failures or leave state half-written, transactions and concurrency, N+1 queries in loops, unbounded memory or loops on user input, time zones and units.

Text marked [REDACTED:\u2026] is a secret that was hidden from you on purpose; never ask for it. A secret committed in the diff is already reported separately, so don't report it again.

Line numbers: use the number shown in the diff's left column (the new file's line number). Only point at lines that exist in the new version of the file.`, REVIEW_SYSTEM = `${PRINCIPLES}

You work with tools that read the repository at the pull request's head. Explore as much as you need, then call submit_findings exactly once. An empty list is a good answer when the code is fine.`, TRIAGE_SYSTEM = `${PRINCIPLES}

Your job right now is triage, not the full review. Read the diff and list the specific spots most likely to hide a real bug or security problem, each as one concrete hypothesis another engineer can check ("the new /export route returns other tenants' rows because the query drops the workspace filter", not "check security"). Prefer fewer, sharper hypotheses. Call submit_hypotheses once.`, VERIFY_SYSTEM = `You are the second reviewer. Another engineer reported a problem in a pull request. Your job is to try to prove them wrong by reading the actual code with the tools: check that the line exists and does what they say, that callers really reach it, that nothing upstream or downstream already prevents it, and that it is a real bug or security problem and not style.

Answer "real" only when the code shows the problem. Answer "not_a_bug" when the code handles it, the claim is wrong, it is only style or a preference, or it depends on things that aren't true here. Answer "unsure" when you could not establish it either way. Then call submit_verdict once.`, finding = {
  type: "object",
  properties: {
    file: { type: "string", description: "Path of the file, as in the diff" },
    line: { type: "integer", description: "Line in the new version of the file" },
    end_line: { type: "integer" },
    severity: { type: "string", enum: [...SEVERITIES], description: "critical: exploitable security hole or data loss; high: wrong behaviour users will hit; medium: real bug in a less common path; low: minor but real" },
    category: { type: "string", enum: ["security", "bug", "reliability", "performance"] },
    title: { type: "string", description: "One short sentence naming the problem" },
    explanation: { type: "string", description: "Why it is wrong and what happens, with the concrete path through the code you verified. 2-5 sentences." },
    suggestion: { type: "string", description: "Optional: replacement code for the lines file:line..end_line, only when you are sure of it" },
    confidence: { type: "number", minimum: 0, maximum: 1 }
  },
  required: ["file", "line", "severity", "category", "title", "explanation", "confidence"]
}, SUBMIT_FINDINGS = {
  name: "submit_findings",
  description: "Submit your verified findings (an empty list when there are none). Call this once, at the end.",
  parameters: { type: "object", properties: { findings: { type: "array", items: finding } }, required: ["findings"] }
}, SUBMIT_HYPOTHESES = {
  name: "submit_hypotheses",
  description: "Submit the spots worth a closer look.",
  parameters: {
    type: "object",
    properties: {
      hypotheses: {
        type: "array",
        items: {
          type: "object",
          properties: { file: { type: "string" }, line: { type: "integer" }, category: { type: "string", enum: ["security", "bug", "reliability", "performance"] }, hypothesis: { type: "string" } },
          required: ["file", "hypothesis"]
        }
      }
    },
    required: ["hypotheses"]
  }
}, SUBMIT_VERDICT = {
  name: "submit_verdict",
  description: "Submit your verdict on the reported problem.",
  parameters: {
    type: "object",
    properties: {
      verdict: { type: "string", enum: ["real", "not_a_bug", "unsure"] },
      severity: { type: "string", enum: [...SEVERITIES], description: "Your own severity if it is real" },
      reason: { type: "string" }
    },
    required: ["verdict", "reason"]
  }
};

// cli/review/pipeline.ts
var SKIP = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|Cargo\.lock|poetry\.lock|Pipfile\.lock|go\.sum|composer\.lock|Gemfile\.lock|mix\.lock|flake\.lock)$|\.min\.(js|css)$|\.(map|snap|svg|png|jpe?g|gif|webp|ico|pdf|woff2?|ttf|eot|mp4|mov|zip|gz|tgz|jar|wasm|lock)$|(^|\/)(node_modules|vendor|dist|build|out|\.next|coverage|__generated__|generated)\//i, RISKY = /auth|login|session|token|secret|password|crypt|permission|role|acl|admin|policy|middleware|guard|route|api|controller|handler|webhook|payment|billing|stripe|sql|query|db|database|migration|upload|file|exec|shell|command|deserial|serializ|redirect|cors|csrf|jwt|oauth|saml|sso/i, SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3 }, isReviewable = (f) => !f.binary && f.status !== "deleted" && !SKIP.test(f.path) && !isSensitivePath(f.path);
function secretFindings(files) {
  let out = [];
  for (let f of files) {
    if (f.binary || f.status === "deleted") continue;
    let added = addedLines(f);
    if (!added.length) continue;
    let hits = scanText(added.map((a) => a.text).join(`
`), { identify: !0 });
    for (let h of hits) {
      let line = added[h.line - 1]?.line;
      line && out.push({
        file: f.path,
        line,
        severity: "critical",
        category: "secret",
        origin: "scan",
        confidence: h.rule === "generic" ? 0.7 : 0.95,
        title: `${h.name} committed in this pull request`,
        body: `\`${h.redacted}\` is in the diff. Anyone who can read this repository, its forks or its history can use it, and deleting the line later does not remove it from git history. Move the value into your secrets manager, read it from the environment instead, and rotate the key at the provider.`,
        secret: { rule: h.rule, name: h.name, hint: h.hint, fp: h.fp, redacted: h.redacted }
      });
    }
  }
  return out;
}
function sharedContext(files, opts, budgetChars = 9e4) {
  let parts = [];
  opts.title && parts.push(`# Pull request: ${opts.title}`), opts.description?.trim() && parts.push(`## Description (from the author; may be wrong)
${opts.description.trim().slice(0, 4e3)}`), opts.rules?.trim() && parts.push(`## The team's review rules and conventions
${opts.rules.trim().slice(0, 8e3)}`), parts.push(`## Changed files
${files.map((f) => `- ${f.path} [${f.status}, ${changedLineCount(f)} lines]${isReviewable(f) ? "" : " (not shown: generated, binary or secret-holding file)"}`).join(`
`)}`);
  let included = /* @__PURE__ */ new Set(), diffs = [], used = parts.join(`

`).length;
  for (let f of files.filter(isReviewable).sort((a, b) => riskScore(b) - riskScore(a))) {
    let d = renderFileDiff(f);
    used + d.length > budgetChars || (diffs.push(d), used += d.length, included.add(f.path));
  }
  let left = files.filter((f) => isReviewable(f) && !included.has(f.path));
  parts.push(`## Diff (new line numbers on the left)
${diffs.join(`

`)}${left.length ? `

(${left.length} more changed file(s) not shown here to save space: ${left.map((f) => f.path).join(", ")}. Read them with read_file when relevant.)` : ""}`);
  let r = redactSecrets(parts.join(`

`));
  return { text: r.text, redactions: r.count, included };
}
var riskScore = (f) => (RISKY.test(f.path) ? 1e3 : 0) + Math.min(changedLineCount(f), 900);
function chunks(files) {
  let out = [], cur = [], size = 0;
  for (let f of [...files].sort((a, b) => riskScore(b) - riskScore(a))) {
    let n2 = changedLineCount(f);
    cur.length && size + n2 > 450 && (out.push(cur), cur = [], size = 0), cur.push(f), size += n2;
  }
  return cur.length && out.push(cur), out.slice(0, 6);
}
var str = (v, max = 4e3) => typeof v == "string" ? v.trim().slice(0, max) : "", sev = (v) => SEVERITIES.includes(String(v)) ? v : null, cat = (v) => CATEGORIES.includes(String(v)) && v !== "secret" ? v : "bug";
function toFinding(raw, byPath) {
  let r = raw ?? {}, file = str(r.file, 500).replace(/^[ab]\//, "").replace(/^\.\//, ""), f = byPath.get(file), line = Math.floor(Number(r.line)), s = sev(r.severity), title = str(r.title, 200), body = str(r.explanation ?? r.body, 3e3);
  if (!f || !Number.isFinite(line) || line < 1 || !s || !title || !body) return null;
  let end = Math.floor(Number(r.end_line)), conf = Number(r.confidence);
  return {
    file,
    line,
    ...Number.isFinite(end) && end >= line && end - line < 60 ? { endLine: end } : {},
    severity: s,
    category: cat(r.category),
    title,
    body,
    ...str(r.suggestion, 4e3) ? { suggestion: str(r.suggestion, 4e3) } : {},
    confidence: Number.isFinite(conf) ? Math.max(0, Math.min(1, conf)) : 0.5,
    origin: "agent"
  };
}
var words = (s) => new Set(s.toLowerCase().replace(/[^a-z0-9_ ]/g, " ").split(/\s+/).filter((w) => w.length > 3));
function similar(a, b) {
  if (a.file !== b.file || Math.abs(a.line - b.line) > 4) return !1;
  if (a.category === b.category) return !0;
  let wa = words(a.title), wb = words(b.title), both = 0;
  for (let w of wa) wb.has(w) && both++;
  return both / Math.max(1, Math.min(wa.size, wb.size)) >= 0.5;
}
function dedupe(list) {
  let sorted = [...list].sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity] || b.confidence - a.confidence), kept = [];
  for (let f of sorted) kept.some((k) => similar(k, f)) || kept.push(f);
  return kept;
}
async function review(input) {
  let { ctx, files, models, opts } = input, log = opts.log ?? (() => {
  }), budget = { maxTokens: opts.maxTokens, used: newUsage() }, reviewable = files.filter(isReviewable), byPath = new Map(files.map((f) => [f.path, f])), changed = reviewable.reduce((n2, f) => n2 + changedLineCount(f), 0), stats = { files: files.length, reviewedFiles: reviewable.length, changedLines: changed, hypotheses: 0, agents: 0, verified: 0, mixedModels: !!models?.mixed, usage: budget.used, redactions: 0, skipped: files.filter((f) => !isReviewable(f)).map((f) => f.path), budgetHit: !1 }, secrets = secretFindings(files);
  if (log(`secret scan: ${secrets.length} finding(s)`), !models || !reviewable.length) return finish(secrets, [], 0);
  let shared = sharedContext(files, opts);
  stats.redactions = shared.redactions;
  let prefix = `${shared.text}

---`, wantHyp = Math.max(3, Math.min(12, 3 + Math.floor(changed / 80))), tri = await runAgent({
    client: models.fast,
    system: TRIAGE_SYSTEM,
    prefix,
    ctx,
    submit: SUBMIT_HYPOTHESES,
    budget,
    maxTurns: 4,
    useRepoTools: !1,
    user: `List up to ${wantHyp} hypotheses for this pull request, riskiest first.`,
    accept: (inp) => Array.isArray(inp.hypotheses) ? inp.hypotheses.map((h) => ({ file: str(h.file, 500).replace(/^[ab]\//, ""), line: Number.isFinite(Number(h.line)) ? Math.floor(Number(h.line)) : void 0, category: str(h.category, 20), hypothesis: str(h.hypothesis, 600) })).filter((h) => h.hypothesis && byPath.has(h.file)).slice(0, wantHyp) : null
  }), hyps = tri.value ?? [];
  stats.hypotheses = hyps.length, log(`triage: ${hyps.length} hypothesis(es)${tri.error ? ` (${tri.error})` : ""}`);
  let jobs = [
    ...hyps.map((h) => ({ kind: "hypothesis", maxTurns: 12, task: `Check this one hypothesis and nothing else. Hypothesis about ${h.file}${h.line ? ` around line ${h.line}` : ""}: ${h.hypothesis}

If the code shows it is real, report it (one finding, or more if you find closely related real problems on the way). If it is not real, submit an empty list.` })),
    ...chunks(reviewable).map((group) => ({ kind: "broad", maxTurns: 16, task: `Review these files from the pull request end to end and report every real problem you can verify: ${group.map((f) => f.path).join(", ")}. Look beyond the changed lines: check how callers use what changed.` }))
  ], candidates = [];
  await pool(jobs, opts.concurrency, async (job, i) => {
    if (budget.used.input + budget.used.output * 4 > budget.maxTokens) {
      stats.budgetHit = !0;
      return;
    }
    stats.agents++;
    let r = await runAgent({
      client: models.main,
      system: REVIEW_SYSTEM,
      prefix,
      ctx,
      tools: REPO_TOOLS,
      submit: SUBMIT_FINDINGS,
      budget,
      maxTurns: job.maxTurns,
      user: job.task,
      accept: (inp) => Array.isArray(inp.findings) ? inp.findings.map((x) => toFinding(x, byPath)).filter((x) => !!x) : null
    });
    r.error === "token budget reached" && (stats.budgetHit = !0), log(`agent ${i + 1}/${jobs.length} (${job.kind}): ${r.value?.length ?? 0} finding(s) in ${r.turns} turn(s)${r.error ? ` (${r.error})` : ""}`), r.value && candidates.push(...r.value);
  });
  let merged = dedupe(candidates), toCheck = merged.slice(0, 16), dropped = candidates.length - merged.length + (merged.length - toCheck.length), verified = [];
  return await pool(toCheck, opts.concurrency, async (f) => {
    if (budget.used.input + budget.used.output * 4 > budget.maxTokens) {
      stats.budgetHit = !0, f.confidence >= 0.85 && SEV_RANK[f.severity] <= 1 ? verified.push({ ...f, verified: "unsure" }) : dropped++;
      return;
    }
    let v = await runAgent({
      client: models.verify,
      system: VERIFY_SYSTEM,
      prefix,
      ctx,
      tools: REPO_TOOLS,
      submit: SUBMIT_VERDICT,
      budget,
      maxTurns: 8,
      user: `Reported problem in ${f.file} line ${f.line}${f.endLine ? `-${f.endLine}` : ""} (${f.severity}, ${f.category}): ${f.title}

${f.body}`,
      accept: (inp) => {
        let verdict2 = str(inp.verdict, 20);
        return ["real", "not_a_bug", "unsure"].includes(verdict2) ? { verdict: verdict2, severity: sev(inp.severity), reason: str(inp.reason, 1e3) } : null;
      }
    });
    stats.verified++;
    let verdict = v.value?.verdict ?? "unsure";
    if (verdict === "real") {
      let s = v.value?.severity && SEV_RANK[v.value.severity] > SEV_RANK[f.severity] ? v.value.severity : f.severity;
      verified.push({ ...f, severity: s, verified: "real" });
    } else verdict === "unsure" && f.confidence >= 0.8 && SEV_RANK[f.severity] <= 1 ? verified.push({ ...f, verified: "unsure" }) : dropped++;
  }), finish(secrets, verified, dropped);
  function finish(sec, found, droppedCount) {
    let all = dedupe([...sec, ...found]).sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity] || b.confidence - a.confidence), posted = [], overflow = [];
    for (let f of all)
      (f.severity === "critical" || SEV_RANK[f.severity] <= SEV_RANK[opts.minSeverity] && posted.length < opts.maxComments ? posted : overflow).push(f);
    return { findings: posted, overflow, dropped: droppedCount, stats };
  }
}

// cli/packages/pr.ts
import { execFileSync as execFileSync2 } from "node:child_process";
import { basename as basename2, dirname, join } from "node:path";

// cli/packages/lock.ts
import { basename } from "node:path";
var pep = (n2) => n2.toLowerCase().replace(/[-_.]+/g, "-"), VERSION = /^v?\d[\w.+!-]*$/;
function npm(text) {
  let j = JSON.parse(text), out = [];
  if (j.packages) {
    for (let [path, p] of Object.entries(j.packages)) {
      let at = path.lastIndexOf("node_modules/");
      at < 0 || p.link || !p.version || /^(file|git)/.test(p.resolved ?? "") || out.push({ eco: "npm", name: p.name ?? path.slice(at + 13), version: p.version });
    }
    return out;
  }
  let walk2 = (d) => {
    for (let [k, p] of Object.entries(d ?? {})) {
      let alias = /^npm:(@?[^@]+)@(.+)$/.exec(p.version ?? "");
      alias ? out.push({ eco: "npm", name: alias[1], version: alias[2] }) : p.version && out.push({ eco: "npm", name: k, version: p.version }), walk2(p.dependencies);
    }
  };
  return walk2(j.dependencies), out;
}
function yarn(text) {
  let out = [];
  for (let block of text.split(/\n(?=\S)/)) {
    let res = /^\s+resolution: "?(@?[^@"]+)@npm:([^"\s]+)"?/m.exec(block);
    if (res) {
      out.push({ eco: "npm", name: res[1], version: res[2] });
      continue;
    }
    if (/^\s+resolution:/m.test(block)) continue;
    let head = /^"?(@?[^@"\s]+)@([^",:]*(?::[^",]*)?)/.exec(block), v = /^\s+version:? "?([^"\s]+)"?/m.exec(block);
    if (!head || !v) continue;
    let alias = /^npm:(@?[^@]+)@/.exec(head[2]);
    /^(file|link|git|https?|portal|workspace):/.test(head[2]) || out.push({ eco: "npm", name: alias?.[1] ?? head[1], version: v[1] });
  }
  return out;
}
function pnpm(text) {
  let out = [], on = !1;
  for (let l of text.split(`
`)) {
    if (/^\S/.test(l)) {
      on = l.startsWith("packages:");
      continue;
    }
    if (!on) continue;
    let m = /^ {2}['"]?\/?(@[^/'"]+\/[^/@'"]+|[^/@'"\s]+)[@/](\d[^('":_\s]*)/.exec(l);
    m && out.push({ eco: "npm", name: m[1], version: m[2] });
  }
  return out;
}
var bun = (text) => [...text.matchAll(/^\s+"[^"]+": \["(@?[^@"]+)@(\d[^"]*)"/gm)].map((m) => ({ eco: "npm", name: m[1], version: m[2] }));
function requirements(text) {
  let out = [];
  for (let l of text.replace(/\\\r?\n/g, " ").split(/\r?\n/)) {
    let m = /^\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*={2,3}\s*([\w.!+-]+)\s*(?:$|[;#\s])/.exec(l);
    m && !m[2].includes("*") && out.push({ eco: "PyPI", name: pep(m[1]), version: m[2] });
  }
  return out;
}
function toml(text, eco) {
  let out = [];
  for (let b of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    let own = b.split(/^\[/m)[0], name = /^name = "([^"]+)"/m.exec(own)?.[1], version = /^version = "([^"]+)"/m.exec(own)?.[1], src = /^source = (.+)$/m.exec(own)?.[1];
    !name || !version || (eco === "crates.io" ? !src?.startsWith('"registry+') : /\b(editable|virtual|directory|path|git)\b/.test(src ?? "")) || out.push({ eco, name: eco === "PyPI" ? pep(name) : name, version });
  }
  return out;
}
function pipfile(text) {
  let j = JSON.parse(text);
  return ["default", "develop"].flatMap((k) => Object.entries(j[k] ?? {}).flatMap(([n2, p]) => p.version?.startsWith("==") ? [{ eco: "PyPI", name: pep(n2), version: p.version.slice(2) }] : []));
}
function goMod(text) {
  let out = [], skip = new Set([...text.matchAll(/^\s*(?:replace\s+)?(\S+)(?:\s+v\S+)?\s+=>/gm)].map((m) => m[1]));
  for (let m of text.matchAll(/^\s*(?:require\s+)?([a-z0-9][\w.~/-]*\.[\w.~/-]+)\s+v(\d\S*)/gim)) skip.has(m[1]) || out.push({ eco: "Go", name: m[1], version: m[2].replace(/\+incompatible$/, "") });
  return out;
}
function gem(text) {
  let out = [];
  for (let b of text.split(/\n(?=[A-Z])/)) if (/^GEM\b/.test(b)) for (let m of b.matchAll(/^ {4}([\w.-]+) \((\d[\w.]*)(?:-[\w.-]+)?\)$/gm)) out.push({ eco: "RubyGems", name: m[1], version: m[2] });
  return out;
}
function composer(text) {
  let j = JSON.parse(text);
  return [...j.packages ?? [], ...j["packages-dev"] ?? []].flatMap((p) => p.name && p.version && VERSION.test(p.version) ? [{ eco: "Packagist", name: p.name.toLowerCase(), version: p.version.replace(/^v/, "") }] : []);
}
var READ = [
  [/^(package-lock|npm-shrinkwrap)\.json$/, npm],
  [/^yarn\.lock$/, yarn],
  [/^pnpm-lock\.yaml$/, pnpm],
  [/^bun\.lock$/, bun],
  [/^requirements[\w.-]*\.txt$/, requirements],
  [/^(poetry|uv)\.lock$/, (t) => toml(t, "PyPI")],
  [/^Cargo\.lock$/, (t) => toml(t, "crates.io")],
  [/^Pipfile\.lock$/, pipfile],
  [/^go\.mod$/, goMod],
  [/^Gemfile\.lock$/, gem],
  [/^composer\.lock$/, composer]
], NOT_OURS = /(^|\/)(node_modules|vendor|third_party|testdata|fixtures|__fixtures__|\.git)\//, isLock = (path) => !NOT_OURS.test(path) && READ.some(([re]) => re.test(basename(path)));
function readLock(path, text) {
  let f = READ.find(([re]) => re.test(basename(path)))?.[1];
  if (!f) return [];
  let all;
  try {
    all = f(text);
  } catch {
    return [];
  }
  let seen = /* @__PURE__ */ new Map();
  for (let p of all) p.name.length < 215 && p.version.length < 120 && seen.set(`${p.name}@${p.version}`, p);
  return [...seen.values()];
}

// cli/packages/osv.ts
var ORDER = ["malware", "critical", "high", "medium", "low"], worse = (a, b) => ORDER.indexOf(a) - ORDER.indexOf(b), askOsv = async (path, body) => {
  for (let i = 0; ; i++)
    try {
      let r = await fetch(`https://api.osv.dev${path}`, { method: body ? "POST" : "GET", headers: { "content-type": "application/json", "user-agent": "keysquid-packages" }, body: body ? JSON.stringify(body) : void 0, signal: AbortSignal.timeout(3e4) });
      if (r.ok) return await r.json();
      if (r.status === 404) return {};
      throw r.status < 500 && r.status !== 429 ? new Error(`OSV.dev said no (${r.status})`) : Object.assign(new Error(`OSV.dev is busy (${r.status})`), { again: !0 });
    } catch (e) {
      if (i >= 2 || !(e.again || e.name === "TimeoutError" || e.name === "TypeError")) throw e;
      await new Promise((ok) => setTimeout(ok, 1500 * (i + 1)));
    }
};
function cmp(a, b) {
  let split = (v) => v.replace(/^v/i, "").replace(/\+.*$/, "").toLowerCase().match(/\d+|[a-z]+/g) ?? [], x = split(a), y = split(b), rank = (s) => /^(post|p|patch|pl|sp|r)$/.test(s) ? 1 : /^(final|ga|release|stable)$/.test(s) ? 0 : -1;
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    let p = x[i], q = y[i];
    if (p === void 0 || q === void 0) {
      let rest = (p === void 0 ? y : x).slice(i), one2 = p === void 0 ? -1 : 1, first = rest.find((s) => !/^0+$/.test(s));
      return first ? /^\d/.test(first) ? one2 : one2 * rank(first) : 0;
    }
    let n2 = /^\d/.test(p), m = /^\d/.test(q);
    if (n2 && m) {
      let d = BigInt(p) - BigInt(q);
      if (d) return d < 0n ? -1 : 1;
    } else {
      if (n2 !== m) return n2 ? 1 : -1;
      if (p !== q) {
        let r = rank(p) - rank(q);
        return r ? Math.sign(r) : p < q ? -1 : 1;
      }
    }
  }
  return 0;
}
function small(a, b, eco) {
  let x = a.replace(/^v/, "").split("."), y = b.replace(/^v/, "").split(".");
  return x[0] === y[0] && (x[0] !== "0" || eco === "Go" || x[1] === y[1]);
}
function cvss3(vector) {
  if (!vector.startsWith("CVSS:3")) return null;
  let m = Object.fromEntries(vector.split("/").slice(1).map((x) => x.split(":"))), S = m.S === "C", v = (k, t) => t[m[k] ?? ""] ?? NaN, imp = { H: 0.56, L: 0.22, N: 0 }, iss = 1 - (1 - v("C", imp)) * (1 - v("I", imp)) * (1 - v("A", imp)), impact = S ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss, ex = 8.22 * v("AV", { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }) * v("AC", { L: 0.77, H: 0.44 }) * v("PR", S ? { N: 0.85, L: 0.68, H: 0.5 } : { N: 0.85, L: 0.62, H: 0.27 }) * v("UI", { N: 0.85, R: 0.62 });
  return Number.isNaN(impact) || Number.isNaN(ex) ? null : impact <= 0 ? 0 : Math.ceil(Math.min(S ? 1.08 * (impact + ex) : impact + ex, 10) * 10 - 1e-9) / 10;
}
function levelOf(v) {
  if (v.id.startsWith("MAL-") || v.aliases?.some((a) => a.startsWith("MAL-"))) return "malware";
  let word = (v.database_specific?.severity ?? v.affected?.find((a) => a.ecosystem_specific?.severity)?.ecosystem_specific?.severity ?? "").toLowerCase(), named = { critical: "critical", high: "high", moderate: "medium", medium: "medium", low: "low" }[word];
  if (named) return named;
  for (let s of v.severity ?? []) {
    let n2 = cvss3(s.score);
    if (n2 !== null) return n2 >= 9 ? "critical" : n2 >= 7 ? "high" : n2 >= 4 ? "medium" : "low";
  }
  return null;
}
var same = (eco, a, b) => !!a && !!b && (eco === "PyPI" ? a.toLowerCase().replace(/[-_.]+/g, "-") === b.toLowerCase().replace(/[-_.]+/g, "-") : eco === "Packagist" ? a.toLowerCase() === b.toLowerCase() : a === b);
function fixOf(v, p) {
  let ends = [];
  for (let a of v.affected ?? [])
    if (!(!same(p.eco, a.package?.name, p.name) || (a.package?.ecosystem ?? "").split(":")[0] !== p.eco))
      for (let r of a.ranges ?? []) {
        if (r.type === "GIT") continue;
        let from = null;
        for (let e of [...r.events ?? []].sort((x, y) => cmp(x.introduced ?? x.fixed ?? x.last_affected ?? "0", y.introduced ?? y.fixed ?? y.last_affected ?? "0")))
          e.introduced !== void 0 ? from = e.introduced : e.fixed !== void 0 && (from !== null && cmp(p.version, from) >= 0 && cmp(p.version, e.fixed) < 0 && ends.push(e.fixed), from = null);
      }
  return ends.sort(cmp)[0] ?? null;
}
async function pool2(list, n2, f) {
  let out = new Array(list.length), i = 0;
  return await Promise.all(Array.from({ length: Math.min(n2, list.length) }, async () => {
    for (; i < list.length; ) {
      let k = i++;
      out[k] = await f(list[k]);
    }
  })), out;
}
var key = (p) => `${p.eco} ${p.name} ${p.version}`;
async function check(pkgs, ask = askOsv, opts = {}) {
  let known = /* @__PURE__ */ new Map(), seen = /* @__PURE__ */ new Map(), vuln = (id) => {
    let v = known.get(id);
    return v || known.set(id, v = ask(`/v1/vulns/${encodeURIComponent(id)}`)), v;
  }, look = async (list) => {
    let todo = [...new Map(list.filter((p) => !seen.has(key(p))).map((p) => [key(p), p])).values()];
    for (let i = 0; i < todo.length; i += 500) {
      let part = todo.slice(i, i + 500).map((p) => ({ p, page: "" }));
      for (let { p } of part) seen.set(key(p), []);
      for (let turn = 0; part.length && turn < 10; turn++) {
        let r = await ask("/v1/querybatch", { queries: part.map(({ p, page }) => ({ package: { name: p.name, ecosystem: p.eco }, version: p.version, ...page ? { page_token: page } : {} })) }), next = [];
        part.forEach((x, k) => {
          let got = r.results?.[k];
          seen.get(key(x.p)).push(...(got?.vulns ?? []).map((v) => v.id)), got?.next_page_token && next.push({ p: x.p, page: got.next_page_token });
        }), part = next;
      }
    }
  }, holes = async (p) => {
    let list = (await pool2(seen.get(key(p)) ?? [], 8, vuln)).filter((v) => v.id && !v.withdrawn && !v.affected?.some((a) => a.database_specific?.informational)), out2 = [];
    for (let v of [...list].sort((a, b) => Number(b.id.startsWith("GHSA")) - Number(a.id.startsWith("GHSA")))) {
      let ids = [v.id, ...v.aliases ?? []], twin = out2.find((h) => h.ids.some((x) => ids.includes(x))), level = levelOf(v), fixed = fixOf(v, p);
      if (twin) {
        twin.ids = [.../* @__PURE__ */ new Set([...twin.ids, ...ids])], level === "malware" && (twin.level = level), twin.fixed ??= fixed;
        continue;
      }
      out2.push({ id: v.id, ids, level: level ?? "medium", title: (v.summary ?? v.details ?? "").replace(/\s+/g, " ").trim().slice(0, 160), fixed });
    }
    return out2.sort((a, b) => worse(a.level, b.level));
  };
  await look(pkgs);
  let out = (await pool2([...new Map(pkgs.filter((p) => seen.get(key(p))?.length).map((p) => [key(p), p])).values()], 6, async (p) => ({ p, holes: await holes(p) }))).filter((b) => b.holes.length).map(({ p, holes: h }) => ({ ...p, level: h[0].level, holes: h, safe: null, near: h[0].level === "malware" ? null : h.map((x) => x.fixed).filter((f) => !!f && small(p.version, f, p.eco)).sort(cmp).at(-1) ?? null }));
  return opts.safe !== !1 && await pool2(out, 4, async (u) => {
    let at = u.level === "malware" || u.holes.some((h) => !h.fixed) ? null : u.holes.map((h) => h.fixed).sort(cmp).at(-1);
    for (let i = 0; at && i < 6; i++) {
      let next = { eco: u.eco, name: u.name, version: at };
      await look([next]);
      let more = await holes(next);
      if (!more.length) {
        u.safe = at;
        return;
      }
      at = more.some((h) => !h.fixed) ? null : more.map((h) => h.fixed).sort(cmp).at(-1);
    }
  }), out.sort((a, b) => worse(a.level, b.level) || a.name.localeCompare(b.name) || cmp(a.version, b.version));
}

// cli/packages/pr.ts
var show = (root, ref, file) => {
  try {
    return execFileSync2("git", ["show", `${ref}:${file}`], { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] });
  } catch {
    return "";
  }
}, MANIFEST = { "package-lock.json": "package.json", "npm-shrinkwrap.json": "package.json", "yarn.lock": "package.json", "pnpm-lock.yaml": "package.json", "bun.lock": "package.json", "poetry.lock": "pyproject.toml", "uv.lock": "pyproject.toml", "Pipfile.lock": "Pipfile", "Cargo.lock": "Cargo.toml", "Gemfile.lock": "Gemfile", "composer.lock": "composer.json" };
function place(root, head, files, lock, p) {
  let name = new RegExp(`(^|[\\s"'/])${p.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?=[\\s"'@=:,)]|$)`, "i");
  for (let file of [join(dirname(lock), MANIFEST[basename2(lock)] ?? ""), lock]) {
    let f = files.find((x) => x.path === file);
    if (!f) continue;
    let can = commentableLines(f), at = show(root, head, file).split(`
`).findIndex((l, i) => can.has(i + 1) && name.test(l));
    if (at >= 0) return { file, line: at + 1 };
  }
  return { file: lock, line: 1 };
}
function asFinding(u, at) {
  let h = u.holes[0], more = u.holes.length - 1, safe = u.safe;
  return u.level === "malware" ? { ...at, severity: "critical", category: "security", title: `${u.name} ${u.version} is malware`, body: `This package was made or changed to steal from the computers it's installed on. Don't merge this. If someone already installed it, replace every key that was on that computer.

More: https://osv.dev/vulnerability/${h.id}`, confidence: 1, origin: "packages" } : { ...at, severity: u.level, category: "security", title: `${u.name} ${u.version} has ${more ? `${more + 1} known holes` : "a known hole"}`, body: `${h.title || "Attackers know how to use it"}.${more ? ` And ${more} more.` : ""} ${safe ? `Safe from ${safe}.` : "There is no safe version yet."}

More: https://osv.dev/vulnerability/${h.id}`.replace(/\.\./g, "."), confidence: 1, origin: "packages" };
}
async function newPackages(root, base, head, files, ask) {
  let out = [], seen = /* @__PURE__ */ new Set();
  for (let f of files.filter((x) => isLock(x.path)).slice(0, 20)) {
    let had = new Set(readLock(f.path, show(root, base, f.path)).map((p) => `${p.name}@${p.version}`)), added = readLock(f.path, show(root, head, f.path)).filter((p) => !had.has(`${p.name}@${p.version}`));
    if (added.length)
      for (let u of await check(added, ask)) {
        let k = `${u.name}@${u.version}`;
        u.level === "low" || seen.has(k) || (seen.add(k), out.push(asFinding(u, place(root, head, files, f.path, u))));
      }
  }
  return out;
}

// cli/review/index.ts
var git2 = (root, args) => execFileSync3("git", args, { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] }).trim(), tryGit = (root, args) => {
  try {
    return git2(root, args);
  } catch {
    return null;
  }
}, REVIEW_HELP = `keysquid review: Squidbot, AI code review focused on security holes, leaked secrets and real bugs.

  keysquid review                    Review this branch against origin's default branch, print the findings
  keysquid review --base main        Compare against another branch or commit
  keysquid review --post             In GitHub Actions: post inline comments and a summary on the pull request

Needs ANTHROPIC_API_KEY and/or OPENAI_API_KEY (your own key). With both, a model from the other provider
double-checks every finding. Without either, only the secret scan runs.

Options:
  --min-severity critical|high|medium|low   Lowest severity to comment on inline (default: medium)
  --max-comments N                          Most inline comments per run (default: 8; critical ones always post)
  --fail-on critical|high|medium|low|none   Exit 1 when a finding this bad or worse remains (default: critical)
  --max-tokens N                            Token budget for one review (default: 1500000)
  --model NAME                              Main model (default: claude-sonnet-5-5, or gpt-6.2-sol with only an OpenAI key)
  --provider anthropic|openai               Which provider leads when both keys are set (default: anthropic)
  --no-packages                             Don't look up new packages at OSV.dev (names and versions only)
  --json                                    Machine-readable output

Your code goes only to the model provider whose key you set, never to Keysquid. Values that look like secrets
are replaced with [REDACTED] first, and .env files, private keys and credential files are never read.
With KEYSQUID_LEAK_KEY set, leaked keys are reported to your Keysquid workspace (rule, place and last 4
characters only) so they can be matched and rotated, along with the review's counts and finding titles.`;
function rulesText(root) {
  let out = [];
  for (let f of [".keysquid/review.md", "REVIEW.md", "CLAUDE.md", "AGENTS.md", ".cursorrules", ".github/copilot-instructions.md"]) {
    let p = join2(root, f);
    if (existsSync2(p))
      try {
        out.push(`From ${f}:
${readFileSync2(p, "utf8").slice(0, 4e3)}`);
      } catch {
      }
  }
  return redactSecrets(out.join(`

`).slice(0, 9e3)).text;
}
function defaultBase(root) {
  let head = tryGit(root, ["symbolic-ref", "--short", "refs/remotes/origin/HEAD"]);
  if (head) return head;
  for (let b of ["origin/main", "origin/master", "main", "master"]) if (tryGit(root, ["rev-parse", "--verify", "--quiet", `${b}^{commit}`])) return b;
  throw new Error("Couldn't find the branch to compare with; pass --base <branch or commit>.");
}
function diffFor(root, base, head) {
  tryGit(root, ["cat-file", "-e", `${base}^{commit}`]) || tryGit(root, ["fetch", "--no-tags", "--quiet", "origin", base]);
  let mb = tryGit(root, ["merge-base", base, head]);
  for (let i = 0; !mb && i < 3; i++)
    tryGit(root, ["fetch", "--no-tags", "--quiet", `--deepen=${200 * (i + 1)}`, "origin"]), mb = tryGit(root, ["merge-base", base, head]);
  let from = mb ?? base;
  return { diff: git2(root, ["diff", "--no-color", "--no-ext-diff", "--find-renames", "-U5", from, head]), mergeBase: from, ...mb ? {} : { warning: "Couldn't find where this branch started (shallow checkout?); compared with the base branch directly. Use fetch-depth: 0 in actions/checkout." } };
}
async function report(base, key2, path, body) {
  try {
    let r = await fetch(`${base}${path}`, { method: "POST", headers: { authorization: `Bearer ${key2}`, "content-type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(2e4) });
    return { ok: r.ok, data: await r.json().catch(() => ({})) };
  } catch {
    return { ok: !1, data: {} };
  }
}
async function runReview(flags, env = process.env) {
  let log = (m) => {
    flags.json || process.stderr.write(`keysquid review: ${m}
`);
  }, root = tryGit(process.cwd(), ["rev-parse", "--show-toplevel"]);
  if (!root) throw new Error("Run this inside a git repository.");
  let pr = null;
  if (env.GITHUB_EVENT_PATH && existsSync2(env.GITHUB_EVENT_PATH))
    try {
      pr = prFromEvent(JSON.parse(readFileSync2(env.GITHUB_EVENT_PATH, "utf8")), env.GITHUB_REPOSITORY);
    } catch {
      pr = null;
    }
  let base = typeof flags.base == "string" ? flags.base : pr?.baseSha ?? defaultBase(root), head = typeof flags.head == "string" ? flags.head : pr?.headSha && tryGit(root, ["cat-file", "-e", `${pr.headSha}^{commit}`]) !== null ? pr.headSha : "HEAD", d = diffFor(root, base, head);
  d.warning && log(d.warning);
  let files = parseDiff(d.diff);
  if (!files.length)
    return log("no changes to review"), 0;
  let models = null;
  try {
    models = modelsFromEnv(env, { model: typeof flags.model == "string" ? flags.model : void 0, provider: typeof flags.provider == "string" ? flags.provider : void 0 });
  } catch (e) {
    log(`${e.message} Running the secret scan only.`);
  }
  let sev2 = (v, dflt) => SEVERITIES.includes(String(v)) ? v : dflt, maxComments = Math.max(1, Math.min(30, Number(flags["max-comments"]) || 8)), maxTokens = Math.max(1e5, Number(flags["max-tokens"]) || 15e5);
  log(`${files.length} changed file(s); ${models ? `${models.main.provider} ${models.main.model}${models.mixed ? ` + ${models.verify.provider} ${models.verify.model} to double-check` : ""}` : "secret scan only"}`);
  let result = await review({
    ctx: { root, base: d.mergeBase, head },
    files,
    models,
    opts: { maxComments, minSeverity: sev2(flags["min-severity"], "medium"), maxTokens, concurrency: Math.max(1, Math.min(8, Number(flags.concurrency) || 4)), rules: rulesText(root), title: pr?.title, description: pr?.body, log }
  });
  if (!flags["no-packages"]) try {
    let found = await newPackages(root, d.mergeBase, head, files), serious = found.filter((f) => f.severity !== "medium");
    result.findings.unshift(...serious);
    for (let f of found) f.severity === "medium" && (result.findings.length < maxComments ? result.findings : result.overflow).push(f);
    found.length && log(`${found.length} unsafe package(s) added`);
  } catch (e) {
    log(`couldn't look up the packages: ${e.message}`);
  }
  let all = [...result.findings, ...result.overflow], reported, leakKey = env.KEYSQUID_LEAK_KEY?.trim();
  if (leakKey) {
    let kbase = (env.KEYSQUID_URL ?? "https://keysquid.com").replace(/\/$/, ""), repoName = pr ? `${pr.owner}/${pr.repo}` : root.split(/[\\/]/).pop() ?? "repo", where = (f) => `${repoName}${pr ? `#${pr.number}` : ""}:${f.file}:${f.line}`, secrets = all.filter((f) => f.secret?.fp), matched = 0;
    if (secrets.length) {
      let r = await report(kbase, leakKey, "/api/leaks", { source: "pr", findings: secrets.map((f) => ({ rule: f.secret.rule, name: f.secret.name, location: where(f), commit: pr?.headSha, hint: f.secret.hint, fp: f.secret.fp })) });
      matched = Number(r.data.matched ?? 0);
    }
    let counts = Object.fromEntries(SEVERITIES.map((s) => [s, all.filter((f) => f.severity === s).length])), rr = await report(kbase, leakKey, "/api/reviews", {
      repo: repoName,
      pr: pr?.number ?? null,
      url: pr ? `https://github.com/${pr.owner}/${pr.repo}/pull/${pr.number}` : null,
      headSha: pr?.headSha ?? tryGit(root, ["rev-parse", head]),
      title: pr?.title?.slice(0, 200) ?? null,
      counts,
      confidence: confidence(all),
      files: result.stats.reviewedFiles,
      changedLines: result.stats.changedLines,
      models: models ? `${models.main.model}${models.mixed ? ` + ${models.verify.model}` : ""}` : "secret scan",
      findings: all.slice(0, 50).map((f) => ({ severity: f.severity, category: f.category, file: f.file, line: f.line, title: f.title }))
    });
    reported = rr.ok ? `Sent to your Keysquid workspace${secrets.length ? `; ${matched} leaked key(s) matched to keys Keysquid manages` : ""}.` : void 0, rr.ok || log("couldn't report to Keysquid (check KEYSQUID_LEAK_KEY); the review itself is unaffected");
  }
  if (flags.post) {
    let token = env.GITHUB_TOKEN ?? env.GH_TOKEN;
    if (!pr) log("--post only works on a pull_request event in GitHub Actions; printing instead");
    else if (!token) log("--post needs GITHUB_TOKEN; printing instead");
    else {
      let gh = new GitHub(token, env.GITHUB_API_URL ?? "https://api.github.com"), modelsLabel = models ? `${models.main.model}${models.mixed ? `, checked by ${models.verify.model}` : ""}` : "secret scan only (no model key set)";
      try {
        let p = await postReview(gh, pr, files, result, modelsLabel, reported);
        log(`posted ${p.inline} inline comment(s)${p.skippedDuplicates ? ` (${p.skippedDuplicates} already posted earlier)` : ""}${p.summaryUrl ? `; summary: ${p.summaryUrl}` : ""}`);
      } catch (e) {
        log(`couldn't post to the pull request: ${e.message}`);
      }
    }
  }
  flags.json ? process.stdout.write(JSON.stringify({ confidence: confidence(all), findings: all.map(({ secret, ...f }) => ({ ...f, ...secret ? { secret: { rule: secret.rule, redacted: secret.redacted } } : {} })), stats: result.stats }, null, 2) + `
`) : process.stdout.write(terminalReport(result));
  let failOn = String(flags["fail-on"] ?? "critical");
  if (failOn === "none") return 0;
  let bar = sev2(failOn, "critical"), order = ["critical", "high", "medium", "low"];
  return all.some((f) => order.indexOf(f.severity) <= order.indexOf(bar)) ? 1 : 0;
}

// cli/packages/index.ts
import { execFileSync as execFileSync4 } from "node:child_process";
import { existsSync as existsSync4, readFileSync as readFileSync4 } from "node:fs";
import { dirname as dirname3, join as join4 } from "node:path";

// cli/packages/fix.ts
import { execFile } from "node:child_process";
import { existsSync as existsSync3, readFileSync as readFileSync3, rmSync, writeFileSync } from "node:fs";
import { basename as basename3, dirname as dirname2, join as join3 } from "node:path";
var ELSE = { pnpm: [["corepack", "pnpm"], ["npx", "--yes", "pnpm@10"]], yarn: [["corepack", "yarn"], ["npx", "--yes", "yarn@1.22.22"]], bun: [["npx", "--yes", "--ignore-scripts=false", "bun@1"]], uv: [["pipx", "run", "uv"]], poetry: [["pipx", "run", "poetry"]] }, run = async (cmd, args, cwd) => {
  try {
    return await one(cmd, args, cwd);
  } catch (e) {
    if (!e.missing) throw e;
    for (let [c, ...a] of ELSE[cmd] ?? []) try {
      return await one(c, [...a, ...args], cwd);
    } catch (x) {
      if (!x.missing) throw x;
    }
    throw new Error(`${cmd} isn't installed here`);
  }
}, one = (cmd, args, cwd) => new Promise((ok, no) => {
  let env = { ...process.env, CI: "1", npm_config_ignore_scripts: "true", YARN_ENABLE_SCRIPTS: "false", YARN_ENABLE_IMMUTABLE_INSTALLS: "false", COMPOSER_NO_INTERACTION: "1", COMPOSER_ALLOW_SUPERUSER: "1", GOFLAGS: "-mod=mod", COREPACK_ENABLE_DOWNLOAD_PROMPT: "0", COREPACK_ENABLE_STRICT: "0" };
  for (let k of Object.keys(env)) /^(GITHUB_TOKEN|GH_TOKEN|KEYSQUID_|ANTHROPIC_|OPENAI_|ACTIONS_|INPUT_)/.test(k) && delete env[k];
  execFile(cmd, args, { cwd, env, timeout: 6e5, maxBuffer: 64 * 1024 * 1024 }, (e, out, err) => e ? no(Object.assign(new Error(`${cmd} ${args[0] ?? ""}: ${String(err || out || e.message).trim().split(`
`).slice(-3).join(" ").slice(0, 300)}`), { missing: e.code === "ENOENT" })) : ok(out));
}), read = (p) => existsSync3(p) ? readFileSync3(p, "utf8") : null, esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), uniq = (a) => [...new Set(a)];
async function newest(name, from, now = Date.now(), get = async (n2) => (await fetch(`https://registry.npmjs.org/${n2.replace("/", "%2f")}`, { signal: AbortSignal.timeout(2e4) })).json()) {
  try {
    let j = await get(name);
    return Object.keys(j.versions ?? {}).filter((v) => /^\d+\.\d+\.\d+$/.test(v) && small(from, v) && cmp(v, from) >= 0 && !j.versions[v].deprecated && now - Date.parse(j.time?.[v] ?? "") > 3 * 864e5).sort(cmp).at(-1) ?? null;
  } catch {
    return null;
  }
}
var DEPS = ["dependencies", "devDependencies", "optionalDependencies"];
function setSpec(text, name, version) {
  let j = JSON.parse(text), out = text;
  for (let d of DEPS) {
    let old = j[d]?.[name], m = old ? /^([~^]?)v?(\d+\.\d+\.\d+)$/.exec(old.trim()) : null;
    !m || cmp(m[2], version) >= 0 || (out = out.replace(new RegExp(`("${d}"\\s*:\\s*\\{[^}]*?"${esc(name)}"\\s*:\\s*")${esc(old)}(")`), `$1${m[1]}${version}$2`));
  }
  return out;
}
function roots(dir, lock, bad) {
  let out = /* @__PURE__ */ new Map(), needs = /* @__PURE__ */ new Map(), manifests = /* @__PURE__ */ new Map(), pj = read(join3(dir, "package.json"));
  if (pj && manifests.set("package.json", JSON.parse(pj)), basename3(lock) === "package-lock.json") {
    let j = JSON.parse(read(lock) ?? "{}");
    for (let [path, p] of Object.entries(j.packages ?? {})) {
      let at = path.lastIndexOf("node_modules/");
      if (at >= 0) {
        let n2 = p.name ?? path.slice(at + 13), s = needs.get(n2) ?? needs.set(n2, /* @__PURE__ */ new Set()).get(n2);
        for (let k of Object.keys({ ...p.dependencies, ...p.optionalDependencies })) s.add(k);
      } else if (path) {
        let t = read(join3(dir, path, "package.json"));
        t && manifests.set(join3(path, "package.json"), JSON.parse(t));
      }
    }
  }
  let leads = (n2, seen = /* @__PURE__ */ new Set()) => bad.has(n2) || [...needs.get(n2) ?? []].some((k) => !seen.has(k) && (seen.add(k), leads(k, seen)));
  for (let [file, j] of manifests) {
    let names = uniq(DEPS.flatMap((d) => Object.keys(j[d] ?? {}))).filter((n2) => needs.size ? leads(n2) : !0);
    names.length && out.set(file, names);
  }
  return out;
}
async function js(dir, lock, bad, go) {
  let kind = basename3(lock), text = read(lock) ?? "", have = /* @__PURE__ */ new Map();
  for (let p of readLock(lock, text)) (!have.has(p.name) || cmp(p.version, have.get(p.name)) > 0) && have.set(p.name, p.version);
  let names = new Set(bad.map((b) => b.name));
  for (let [file, list] of roots(dir, lock, names)) {
    let t = read(join3(dir, file)), j = JSON.parse(t);
    for (let n2 of list) {
      let spec = DEPS.map((d) => j[d]?.[n2]).find(Boolean)?.replace(/^[~^]?v?/, "");
      if (!spec || !/^\d+\.\d+\.\d+$/.test(spec)) continue;
      let from = have.get(n2) && small(spec, have.get(n2)) ? have.get(n2) : spec, to = await newest(n2, from) ?? bad.find((b) => b.name === n2 && b.near)?.near;
      to && (t = setSpec(t, n2, to));
    }
    writeFileSync(join3(dir, file), t);
  }
  let all = [...names];
  if (kind === "package-lock.json" || kind === "npm-shrinkwrap.json") {
    let f = ["--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"];
    await go("npm", ["install", ...f], dir), await go("npm", ["update", ...all, ...f], dir);
  } else if (kind === "pnpm-lock.yaml")
    await go("pnpm", ["install", "--lockfile-only", "--ignore-scripts", "--no-frozen-lockfile"], dir), await go("pnpm", ["update", "--recursive", "--lockfile-only", "--ignore-scripts", "--depth", "100", ...all], dir);
  else if (kind === "bun.lock")
    cut(lock, all, /^\s+"[^"]+": \["(@?[^@"]+)@/), await go("bun", ["install", "--lockfile-only", "--ignore-scripts"], dir);
  else if (/^__metadata:/m.test(text)) {
    let yarn2 = (a) => go("corepack", ["yarn", ...a], dir).catch(() => go("yarn", a, dir));
    await yarn2(["install", "--mode=update-lockfile"]), await yarn2(["up", "-R", ...all, "--mode=update-lockfile"]);
  } else
    writeFileSync(lock, text.split(/\n(?=\S)/).filter((b) => !names.has(/^"?(@?[^@"\s]+)@/.exec(b)?.[1] ?? "")).join(`
`)), await go("yarn", ["install", "--ignore-scripts", "--non-interactive", "--ignore-engines", "--no-progress"], dir);
}
function cut(lock, names, line) {
  let t = read(lock);
  writeFileSync(lock, t.split(`
`).filter((l) => !names.includes(line.exec(l)?.[1] ?? "")).join(`
`));
}
var swap = (file, name, from, to, make) => {
  let t = read(file);
  t && writeFileSync(file, t.replace(make(esc(name).replace(/-/g, "[-_.]"), esc(from)), (_, a, b) => `${a}${to}${typeof b == "string" ? b : ""}`));
};
async function change(dir, lock, bad, go) {
  let kind = basename3(lock), near = bad.filter((b) => b.near);
  if (/^(package-lock|npm-shrinkwrap)\.json$|^(yarn|bun)\.lock$|^pnpm-lock\.yaml$/.test(kind)) return js(dir, lock, bad, go);
  if (!(!near.length && !/^(uv|poetry|composer|Gemfile)\.lock$/.test(kind))) {
    if (/^requirements/.test(kind)) {
      for (let b of near) swap(lock, b.name, b.version, b.near, (n2, v) => new RegExp(`(^\\s*${n2}\\s*(?:\\[[^\\]]*\\])?\\s*={2,3}\\s*)${v}(?=\\s|;|#|$)`, "gim"));
      await go("python3", ["-m", "pip", "install", "--dry-run", "--quiet", "--ignore-installed", "--only-binary", ":all:", "--no-input", "-r", basename3(lock)], dir).catch((e) => {
        if (/ResolutionImpossible|conflicting dependencies|incompatible/i.test(e.message)) throw e;
      });
      return;
    }
    if (kind === "uv.lock" || kind === "poetry.lock") {
      for (let b of near) swap(join3(dir, "pyproject.toml"), b.name, b.version, b.near, (n2, v) => new RegExp(`(["']${n2}(?:\\[[^\\]]*\\])?\\s*==\\s*|^${n2}\\s*=\\s*["'](?:==)?)${v}(?=["'\\s;,])`, "gim"));
      return void (kind === "uv.lock" ? await go("uv", ["lock", "--no-build", ...bad.flatMap((b) => ["--upgrade-package", b.name])], dir) : await go("poetry", ["update", "--lock", "--no-interaction", ...bad.map((b) => b.name)], dir));
    }
    if (kind === "Cargo.lock") {
      for (let b of near) await go("cargo", ["update", "--package", `${b.name}@${b.version}`, "--precise", b.near], dir).catch(() => {
      });
      let now = read(lock), still = (n2, v) => now.includes(`name = "${n2}"
version = "${v}"`), up = now.split(/^\[\[package\]\]\s*$/m).slice(1).filter((p) => /^source = "registry/m.test(p) && bad.some((b) => still(b.name, b.version) && new RegExp(`^ "${esc(b.name)}( ${esc(b.version)})?[" ]`, "m").test(p))).map((p) => `${/^name = "([^"]+)"/m.exec(p)[1]}@${/^version = "([^"]+)"/m.exec(p)[1]}`);
      for (let x of [...up, ...bad.filter((b) => still(b.name, b.version)).map((b) => `${b.name}@${b.version}`)]) await go("cargo", ["update", "--package", x], dir).catch(() => {
      });
      return;
    }
    if (kind === "go.mod") {
      await go("go", ["mod", "edit", ...near.map((b) => `-require=${b.name}@v${b.near}`)], dir), await go("go", ["mod", "tidy"], dir);
      return;
    }
    if (kind === "Gemfile.lock") {
      for (let b of near) swap(join3(dir, "Gemfile"), b.name, b.version, b.near, (n2, v) => new RegExp(`(^\\s*gem\\s+["']${n2}["']\\s*,\\s*["'](?:=\\s*)?)${v}(["'])`, "gim"));
      await go("bundle", ["lock", "--minor", "--strict", "--update", ...bad.map((b) => b.name)], dir);
      return;
    }
    if (kind === "composer.lock") {
      for (let b of near) swap(join3(dir, "composer.json"), b.name, b.version, b.near, (n2, v) => new RegExp(`("${n2}"\\s*:\\s*")v?${v}(")`, "gi"));
      await go("composer", ["update", ...bad.map((b) => b.name), "--with-dependencies", "--no-install", "--no-scripts", "--no-plugins", "--ignore-platform-reqs"], dir);
      return;
    }
  }
}
var around = (lock) => {
  let d = dirname2(lock);
  return [lock, ...({ "Cargo.lock": ["Cargo.toml"], "go.mod": ["go.sum"], "Gemfile.lock": ["Gemfile"], "composer.lock": ["composer.json"], "uv.lock": ["pyproject.toml"], "poetry.lock": ["pyproject.toml"] }[basename3(lock)] ?? (/^requirements|^Pipfile/.test(basename3(lock)) ? [] : ["package.json", "pnpm-workspace.yaml"])).map((f) => join3(d, f))];
}, weight = (list) => list.reduce((n2, u) => n2 + u.holes.length, 0);
async function fix(root, file, bad, o = {}) {
  let lock = join3(root, file), dir = dirname2(lock), touched = uniq([...around(lock), ...(o.extra ?? []).map((f) => join3(root, f))]), start = new Map(touched.map((f) => [f, read(f)])), size = readLock(lock, start.get(lock) ?? "").length, was = new Map(bad.map((b) => [`${b.name}@${b.version}`, b])), left = bad, error;
  for (let i = 0; i < 3 && left.length; i++) {
    let before = new Map(touched.map((f) => [f, read(f)])), back = () => {
      for (let [f, t] of before) t !== null ? writeFileSync(f, t) : existsSync3(f) && rmSync(f);
    };
    try {
      await change(dir, lock, left, o.run ?? run);
      let now = readLock(lock, read(lock) ?? ""), next = await check(now, o.ask);
      if (now.length < size * 0.5 || weight(next) >= weight(left) || next.some((l) => l.level === "malware" && !was.has(`${l.name}@${l.version}`))) {
        back();
        break;
      }
      left = next;
    } catch (e) {
      back(), i || (error = e.message);
      break;
    }
  }
  let at = /* @__PURE__ */ new Map();
  for (let p of readLock(lock, read(lock) ?? "")) (at.get(p.name) ?? at.set(p.name, []).get(p.name)).push(p.version);
  let changes = [...was.values()].filter((b) => !at.get(b.name)?.includes(b.version)).map((b) => {
    let to = (at.get(b.name) ?? []).filter((v) => cmp(v, b.version) > 0).sort(cmp), next = to.find((v) => small(b.version, v, b.eco)) ?? to[0] ?? "", h = b.holes.find((x) => !next || x.fixed && cmp(x.fixed, next) <= 0) ?? b.holes[0];
    return { name: b.name, from: b.version, to: next, level: h.level, title: h.title, id: h.id };
  });
  return { file, changes: changes.sort((a, b) => worse(a.level, b.level) || a.name.localeCompare(b.name)), left, files: touched.filter((f) => read(f) !== start.get(f)).map((f) => f.slice(root.length + 1)), ...error ? { error } : {} };
}

// cli/packages/index.ts
var BRANCH = "keysquid/safe-packages", MARK = "<!-- keysquid-packages -->", LEVELS = ["critical", "high", "medium", "low"], WORD = { malware: "Malware", critical: "Critical", high: "High", medium: "Medium", low: "Low" }, git3 = (root, args) => execFileSync4("git", args, { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] }).trim(), tryGit2 = (root, args) => {
  try {
    return git3(root, args);
  } catch {
    return null;
  }
}, PACKAGES_HELP = `keysquid packages: find unsafe packages and move to safe versions.

  keysquid packages              List the packages in this project with known holes (exit code 1 when there are any)
  keysquid packages --fix        Also move to safe versions: changes your lock files, installs and runs nothing
  keysquid packages --fix --post In GitHub Actions: put the fix in a pull request

Options:
  --min-severity critical|high|medium|low   What counts (default: high; malware always does)
  --json                                    Machine-readable output

Reads npm, pnpm, yarn, bun, pip, poetry, uv, Pipenv, Go, Cargo, Bundler and Composer lock files. Only the names and
versions of packages are looked up, at OSV.dev. With KEYSQUID_LEAK_KEY set, the list also shows on Company check in
your Keysquid workspace. Your code never leaves your computer.
`;
async function findUnsafe(root, files, text, ask, opts) {
  let list = files.filter(isLock).slice(0, 60).map((file) => ({ file, pkgs: readLock(file, text(file) ?? "") })).filter((x) => x.pkgs.length), bad = await check(list.flatMap((x) => x.pkgs), ask, opts), by = new Map(bad.map((b) => [`${b.eco} ${b.name} ${b.version}`, b]));
  return list.map((x) => ({ ...x, bad: x.pkgs.map((p) => by.get(`${p.eco} ${p.name} ${p.version}`)).filter((b) => !!b).sort((a, b) => worse(a.level, b.level) || a.name.localeCompare(b.name)) }));
}
var cell2 = (s) => s.replace(/[|`<>]/g, " ").replace(/\s+/g, " ").trim(), link = (id) => `[${id}](https://osv.dev/vulnerability/${id})`, n = (k, one2) => `${k} ${one2}${k === 1 ? "" : "s"}`;
function pullRequest(done) {
  let all = done.flatMap((d) => d.changes.map((c) => ({ ...c, file: d.file }))), left = done.flatMap((d) => d.left.map((u) => ({ ...u, file: d.file }))), several = done.length > 1, bad = all.filter((c) => c.level !== "medium" && c.level !== "low").length, b = [MARK, `This moves ${n(all.length, "package")} to safer versions${bad ? `. ${all.length === 1 ? "It has" : bad === all.length ? "All of them have" : `${bad} of them ${bad === 1 ? "has" : "have"}`} a serious hole that attackers know about` : ""}.`, "", "**What to do:** let your tests run, then merge. If your tests don't start by themselves, close this pull request and open it again.", "", `| Package | From | To | How bad | What was wrong |${several ? " Where |" : ""}`, `|---|---|---|---|---|${several ? "---|" : ""}`];
  for (let c of all.slice(0, 80)) b.push(`| ${cell2(c.name)} | ${cell2(c.from)} | ${c.to ? cell2(c.to) : "not needed any more"} | ${WORD[c.level]} | ${cell2(c.title) || "Known hole"} ${link(c.id)} |${several ? ` ${cell2(c.file)} |` : ""}`);
  if (left.length) {
    b.push("", `<details><summary>${n(left.length, "package")} ${left.length === 1 ? "needs" : "need"} a bigger step, so ${left.length === 1 ? "it isn't" : "they aren't"} in here</summary>`, "");
    for (let u of left.slice(0, 60)) b.push(`- **${cell2(u.name)} ${cell2(u.version)}** (${WORD[u.level].toLowerCase()}): ${u.level === "malware" ? "this is malware. Remove it today" : u.safe ? `safe from ${cell2(u.safe)}` : "no safe version yet"}${several ? `, in ${cell2(u.file)}` : ""} ${link(u.holes[0].id)}`);
    b.push("", "</details>");
  }
  return b.push("", "<sub>Squidbot by Keysquid. It runs in your own GitHub Actions and only looks up names and versions of packages. Nothing was installed or run to make this change.</sub>"), { title: `Move ${n(all.length, "package")} to safer versions`, body: b.join(`
`) };
}
async function report2(env, body) {
  let key2 = env.KEYSQUID_LEAK_KEY?.trim();
  if (!key2) return null;
  try {
    let r = await fetch(`${(env.KEYSQUID_URL ?? "https://keysquid.com").replace(/\/$/, "")}/api/check/packages`, { method: "POST", headers: { authorization: `Bearer ${key2}`, "content-type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(2e4) });
    return r.ok ? "Sent to Company check in your Keysquid workspace." : `Couldn't report to Keysquid: ${(await r.json().catch(() => ({}))).error ?? r.status}`;
  } catch {
    return "Couldn't reach Keysquid; the check itself is unaffected.";
  }
}
async function openPull(root, done, gh, repo, base) {
  let files = [...new Set(done.flatMap((d) => d.files))], pr = pullRequest(done), [owner] = repo.split("/"), who = ["-c", "user.name=Squidbot", "-c", "user.email=41898282+github-actions[bot]@users.noreply.github.com"];
  git3(root, ["add", "--", ...files]);
  let tree = git3(root, ["write-tree"]), there = tryGit2(root, ["fetch", "--quiet", "--depth=1", "origin", `refs/heads/${BRANCH}`]) === null ? null : tryGit2(root, ["rev-parse", "FETCH_HEAD^{tree}"]);
  if (tree !== there) {
    let c = git3(root, [...who, "commit-tree", tree, "-p", git3(root, ["rev-parse", "HEAD"]), "-m", pr.title]);
    git3(root, ["push", "--quiet", "--force", "origin", `${c}:refs/heads/${BRANCH}`]);
  }
  git3(root, ["reset", "--quiet"]);
  let open = await gh.req("GET", `/repos/${repo}/pulls?state=open&head=${owner}:${BRANCH}&base=${encodeURIComponent(base)}`), mine = Array.isArray(open.data) ? open.data[0] : void 0;
  if (mine)
    return await gh.req("PATCH", `/repos/${repo}/pulls/${mine.number}`, pr), mine.html_url;
  let made = await gh.req("POST", `/repos/${repo}/pulls`, { ...pr, head: BRANCH, base, maintainer_can_modify: !0 });
  return made.ok && made.data.html_url ? made.data.html_url : `https://github.com/${repo}/compare/${base}...${BRANCH}?expand=1`;
}
async function runPackages(flags, env = process.env, o = {}) {
  let log = (m) => {
    flags.json || process.stderr.write(`keysquid packages: ${m}
`);
  }, cwd = o.cwd ?? process.cwd(), root = tryGit2(cwd, ["rev-parse", "--show-toplevel"]) ?? cwd, tracked = tryGit2(root, ["ls-files", "-z"])?.split("\0").filter(Boolean) ?? [], files = tracked.length ? tracked : LOCKS.filter((f) => existsSync4(join4(root, f))), found = await findUnsafe(root, files, (f) => {
    try {
      return readFileSync4(join4(root, f), "utf8");
    } catch {
      return null;
    }
  }, o.ask);
  if (!found.length)
    return log("no lock files here, so there is nothing to look up"), flags.json && process.stdout.write(`[]
`), 0;
  let min = LEVELS.includes(flags["min-severity"]) ? flags["min-severity"] : "high", counts = (u) => worse(u.level, min) <= 0, total = new Set(found.flatMap((f) => f.pkgs.map((p) => `${p.eco} ${p.name} ${p.version}`))).size, todo = found.map((f) => ({ ...f, bad: f.bad })), url, done = [];
  if (log(`${n(total, "package")} in ${n(found.length, "lock file")}, ${new Set(found.flatMap((f) => f.bad.filter(counts).map((b) => `${b.name}@${b.version}`))).size} unsafe`), flags.fix) {
    let manifests = files.filter((f) => /(^|\/)package\.json$/.test(f) && !/(^|\/)(node_modules|vendor|fixtures|__fixtures__|testdata)\//.test(f));
    for (let f of found.filter((x) => x.bad.some(counts))) {
      let at = dirname3(f.file), r = await fix(root, f.file, f.bad, { run: o.run, ask: o.ask, extra: manifests.filter((m) => at === "." || m.startsWith(`${at}/`)) });
      done.push(r), log(r.error ? `${f.file}: ${r.error}` : `${f.file}: ${n(r.changes.length, "package")} moved to a safer version${r.left.length ? `, ${r.left.length} ${r.left.length === 1 ? "needs" : "need"} a bigger step` : ""}`);
    }
    todo = found.map((f) => {
      let r = done.find((d) => d.file === f.file);
      return r ? { ...f, bad: r.left } : f;
    }), done = done.filter((d) => d.changes.length);
    let repo = env.GITHUB_REPOSITORY, token = env.GITHUB_TOKEN ?? env.GH_TOKEN;
    if (flags.post && done.length)
      if (!repo || !token) log("--post works in GitHub Actions; the change is in your files");
      else {
        let base = env.KEYSQUID_BASE || env.GITHUB_REF_NAME || "main";
        try {
          url = await openPull(root, done, o.gh ?? new GitHub(token, env.GITHUB_API_URL ?? "https://api.github.com"), repo, base), log(`the fix: ${url}`);
        } catch (e) {
          log(`couldn't put the fix on GitHub (does the workflow have "contents: write" and "pull-requests: write"?): ${e.message.split(`
`)[0]}`);
        }
      }
  }
  let list = (flags.fix && !flags.post ? todo : found).flatMap((f) => f.bad.filter(counts).map((b) => ({ eco: b.eco, name: b.name, version: b.version, level: b.level, safe: b.safe, id: b.holes[0].id, title: b.holes[0].title, file: f.file, ...url && done.some((d) => d.file === f.file && d.changes.some((c) => c.name === b.name && c.from === b.version)) ? { fix: url } : {} }))), repoName = env.GITHUB_REPOSITORY ?? /[:/]([\w.-]+\/[\w.-]+?)(?:\.git)?$/.exec(tryGit2(root, ["remote", "get-url", "origin"]) ?? "")?.[1] ?? root.split(/[\\/]/).pop() ?? "project", said = await report2(env, { repo: repoName, packages: total, findings: list.slice(0, 300) });
  if (said && log(said), flags.json) process.stdout.write(`${JSON.stringify(list, null, 2)}
`);
  else for (let x of list) process.stdout.write(`${WORD[x.level].toUpperCase().padEnd(9)} ${x.name} ${x.version}  ${x.level === "malware" ? "remove it" : x.safe ? `safe from ${x.safe}` : "no safe version yet"}  (${x.file})
          ${x.title}
`);
  return !flags.json && !list.length && process.stdout.write(`No unsafe packages.
`), flags.post || !list.length ? 0 : 1;
}
var LOCKS = ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "requirements.txt", "poetry.lock", "uv.lock", "Pipfile.lock", "go.mod", "Cargo.lock", "Gemfile.lock", "composer.lock"];

// cli/index.ts
var CLI_VERSION = "0.3.0", CONFIG_DIR = process.env.KEYSQUID_CONFIG_DIR ?? join5(homedir(), ".config", "keysquid"), CONFIG_FILE = join5(CONFIG_DIR, "config.json");
function die(msg, code = 1) {
  process.stderr.write(`keysquid: ${msg}
`), process.exit(code);
}
function parseArgs(argv) {
  let flags = {}, pos = [], rest = [];
  for (let i = 0; i < argv.length; i++) {
    let a = argv[i];
    if (a === "--") {
      rest = argv.slice(i + 1);
      break;
    }
    if (a.startsWith("--")) {
      let [k, v] = a.slice(2).split("=", 2);
      v !== void 0 ? flags[k] = v : argv[i + 1] && !argv[i + 1].startsWith("--") ? flags[k] = argv[++i] : flags[k] = !0;
    } else pos.push(a);
  }
  return { flags, pos, rest };
}
function readConfig() {
  try {
    return JSON.parse(readFileSync5(CONFIG_FILE, "utf8"));
  } catch {
    return {};
  }
}
function repoConfig() {
  let dir = process.cwd();
  for (let i = 0; i < 20; i++) {
    let f = join5(dir, ".keysquid.json");
    if (existsSync5(f)) return JSON.parse(readFileSync5(f, "utf8"));
    let up = resolve2(dir, "..");
    if (up === dir) break;
    dir = up;
  }
  return {};
}
function creds() {
  let c = readConfig(), url = process.env.KEYSQUID_AGENT_URL ?? c.url;
  url || die("set KEYSQUID_AGENT_URL or run `keysquid login --url http://your-agent:8787`");
  let u = new URL(url);
  return u.protocol !== "https:" && !["localhost", "127.0.0.1", "::1"].includes(u.hostname) && !process.env.KEYSQUID_ALLOW_HTTP && process.stderr.write(`keysquid: warning: ${u.origin} isn't https. Only use plain HTTP on a private network.
`), {
    url,
    clientId: process.env.KEYSQUID_CLIENT_ID ?? c.clientId,
    clientSecret: process.env.KEYSQUID_CLIENT_SECRET ?? c.clientSecret,
    token: process.env.KEYSQUID_TOKEN ?? c.token
  };
}
async function api(url, init = {}) {
  let res = await fetch(url, { ...init, signal: AbortSignal.timeout(3e4) }), text = await res.text(), body = text;
  try {
    body = JSON.parse(text);
  } catch {
  }
  return res.ok || die((body?.error?.message ?? `request failed (${res.status})`) + ` [${res.status}]`), body;
}
async function accessToken() {
  let c = creds(), login = c.token ? await api(`${c.url}/v1/auth/token/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ token: c.token }) }) : c.clientId && c.clientSecret ? await api(`${c.url}/v1/auth/universal/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ clientId: c.clientId, clientSecret: c.clientSecret }) }) : die("no credentials: set KEYSQUID_CLIENT_ID and KEYSQUID_CLIENT_SECRET (or KEYSQUID_TOKEN), or run `keysquid login`");
  return { url: c.url, token: login.accessToken };
}
function target(flags) {
  let r = repoConfig(), project = String(flags.project ?? process.env.KEYSQUID_PROJECT ?? r.project ?? ""), env = String(flags.env ?? process.env.KEYSQUID_ENV ?? r.env ?? ""), path = String(flags.path ?? process.env.KEYSQUID_PATH ?? r.path ?? "/");
  return (!project || !env) && die("say which secrets: --project <slug> --env <env> (or `keysquid init`)"), { project, env, path };
}
async function fetchSecrets(flags) {
  let { url, token } = await accessToken(), t = target(flags), q = new URLSearchParams({ project: t.project, env: t.env, path: t.path, recursive: String(!!flags.recursive), expand: String(flags.expand !== "false"), imports: String(flags.imports !== "false") }), r = await api(`${url}/v1/secrets?${q}`, { headers: { authorization: `Bearer ${token}` } });
  for (let w of r.warnings ?? []) process.stderr.write(`keysquid: warning: ${w}
`);
  let secrets = r.secrets;
  if (flags.op !== !1 && flags["no-op"] !== !0)
    try {
      secrets = resolveOpRefs(r.secrets, (ref) => execFileSync5("op", ["read", "--no-newline", ref], { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"], timeout: 3e4 })).map((x, i) => ({ ...r.secrets[i], value: x.value }));
    } catch (e) {
      die(e.message);
    }
  return { ...t, secrets, url, token };
}
var quoteShell = (v) => `'${v.replace(/'/g, "'\\''")}'`, quoteDotenv = (v) => /^[A-Za-z0-9_./:@-]*$/.test(v) ? v : JSON.stringify(v), quoteYaml = (v) => JSON.stringify(v);
async function main() {
  let [cmd, ...argv] = process.argv.slice(2), { flags, pos, rest } = parseArgs(argv);
  switch (cmd) {
    case "init": {
      let cfg = { project: String(flags.project ?? ""), env: String(flags.env ?? "dev"), path: String(flags.path ?? "/") };
      cfg.project || die("keysquid init --project <slug> [--env dev] [--path /]"), writeFileSync2(".keysquid.json", JSON.stringify(cfg, null, 2) + `
`), process.stdout.write(`wrote .keysquid.json (no secrets in it, safe to commit)
`);
      return;
    }
    case "login": {
      let url = String(flags.url ?? process.env.KEYSQUID_AGENT_URL ?? "");
      url || die("keysquid login --url http://your-agent:8787 [--client-id \u2026 --client-secret \u2026 | --token kwi_\u2026]");
      let cfg = { url: url.replace(/\/$/, "") };
      flags.token ? cfg.token = String(flags.token) : (cfg.clientId = String(flags["client-id"] ?? process.env.KEYSQUID_CLIENT_ID ?? ""), cfg.clientSecret = String(flags["client-secret"] ?? process.env.KEYSQUID_CLIENT_SECRET ?? ""), (!cfg.clientId || !cfg.clientSecret) && die("pass --client-id and --client-secret (or --token)")), mkdirSync(CONFIG_DIR, { recursive: !0, mode: 448 }), writeFileSync2(CONFIG_FILE, JSON.stringify(cfg, null, 2), { mode: 384 }), chmodSync(CONFIG_FILE, 384), process.env.KEYSQUID_AGENT_URL = cfg.url, await accessToken(), process.stdout.write(`logged in; credentials saved to ${CONFIG_FILE} (mode 600)
`);
      return;
    }
    case "run": {
      rest.length || die("keysquid run [--project \u2026] [--env \u2026] [--path \u2026] -- <command> [args\u2026]");
      let { secrets } = await fetchSecrets(flags), env = { ...process.env };
      for (let s of secrets) (!flags["preserve-env"] || env[s.key] === void 0) && (env[s.key] = s.value);
      for (let k of ["KEYSQUID_CLIENT_SECRET", "KEYSQUID_TOKEN"]) delete env[k];
      let child = spawn(rest[0], rest.slice(1), { stdio: "inherit", env });
      for (let sig of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(sig, () => child.kill(sig));
      child.on("exit", (code, signal) => process.exit(code ?? (signal ? 128 : 1))), child.on("error", (e) => die(e.message));
      return;
    }
    case "export": {
      let { secrets } = await fetchSecrets(flags), fmt = String(flags.format ?? "dotenv"), out = fmt === "json" ? JSON.stringify(Object.fromEntries(secrets.map((s) => [s.key, s.value])), null, 2) : fmt === "yaml" ? secrets.map((s) => `${s.key}: ${quoteYaml(s.value)}`).join(`
`) : fmt === "shell" ? secrets.map((s) => `export ${s.key}=${quoteShell(s.value)}`).join(`
`) : secrets.map((s) => `${s.key}=${quoteDotenv(s.value)}`).join(`
`);
      flags.output ? (writeFileSync2(String(flags.output), out + `
`, { mode: 384 }), process.stderr.write(`wrote ${secrets.length} secrets to ${flags.output} (mode 600). Don't commit it.
`)) : process.stdout.write(out + `
`);
      return;
    }
    case "secrets": {
      let sub = pos[0] ?? "list";
      if (sub === "list") {
        let { secrets } = await fetchSecrets(flags);
        for (let s of secrets) process.stdout.write(`${s.path === "/" ? "" : s.path + "/"}${s.key}${flags.values ? `=${s.value}` : ""}
`);
        return;
      }
      if (sub === "get") {
        let key2 = pos[1] ?? die("keysquid secrets get KEY"), { url, token } = await accessToken(), t = target(flags), r = await api(`${url}/v1/secrets/${encodeURIComponent(key2)}?${new URLSearchParams(t)}`, { headers: { authorization: `Bearer ${token}` } });
        process.stdout.write(r.secret.value + (flags.raw ? "" : `
`));
        return;
      }
      if (sub === "set") {
        let key2 = pos[1] ?? die('keysquid secrets set KEY VALUE   (VALUE "-" reads stdin)'), value = pos[2] ?? die('keysquid secrets set KEY VALUE   (VALUE "-" reads stdin)');
        value === "-" && (value = readFileSync5(0, "utf8").replace(/\n$/, ""));
        let { url, token } = await accessToken(), t = target(flags), r = await api(`${url}/v1/secrets/${encodeURIComponent(key2)}?${new URLSearchParams(t)}`, {
          method: "PUT",
          headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
          body: JSON.stringify({ value, comment: flags.comment ? String(flags.comment) : void 0 })
        });
        process.stdout.write(`${key2} saved (version ${r.version})
`);
        return;
      }
      die(`unknown subcommand: secrets ${sub}`);
    }
    case "review": {
      if (flags.help || pos[0] === "help") {
        process.stdout.write(`${REVIEW_HELP}
`);
        return;
      }
      let code = 0;
      try {
        code = await runReview(flags);
      } catch (e) {
        die(e.message);
      }
      process.exit(code);
    }
    case "packages": {
      if (flags.help || pos[0] === "help") {
        process.stdout.write(PACKAGES_HELP);
        return;
      }
      let code = 0;
      try {
        code = await runPackages(flags);
      } catch (e) {
        die(e.message);
      }
      process.exit(code);
    }
    case "scan": {
      if (flags.help || flags.h || pos[0] === "help") {
        process.stdout.write(SCAN_HELP);
        return;
      }
      if (pos[0] === "install-hook") {
        let root = execFileSync5("git", ["rev-parse", "--show-toplevel"], { encoding: "utf8" }).trim(), hook = join5(root, ".git", "hooks", "pre-commit");
        existsSync5(hook) && !readFileSync5(hook, "utf8").includes("keysquid scan") && die(`${hook} already exists; add \`keysquid scan --staged\` to it yourself`), writeFileSync2(hook, `#!/bin/sh
# Added by keysquid: blocks commits that contain secrets. Skip once with: git commit --no-verify
if command -v keysquid >/dev/null 2>&1; then exec keysquid scan --staged; else exec npx --yes keysquid scan --staged; fi
`, { mode: 493 }), process.stdout.write(`installed ${hook}
`);
        return;
      }
      let report3 = !!flags.report;
      typeof flags.report == "string" && pos.unshift(flags.report);
      let findings = [], push = (text, file, commit) => {
        for (let x of scanText(text, { identify: report3 })) findings.push({ ...x, file, ...commit ? { commit } : {} });
      }, source = "repo";
      if (flags.staged) {
        source = "staged";
        let files = execFileSync5("git", ["diff", "--cached", "--name-only", "--diff-filter=ACM"], { encoding: "utf8" }).split(`
`).filter(Boolean);
        for (let f of files) push(execFileSync5("git", ["show", `:${f}`], { encoding: "utf8", maxBuffer: 20 * 1024 * 1024 }), f);
      } else if (flags.history) {
        source = "history";
        let max = Number(flags["max-commits"] ?? 5e3), shas = execFileSync5("git", ["rev-list", "--all", `--max-count=${max}`], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }).split(`
`).filter(Boolean);
        for (let sha of shas) {
          let diff = execFileSync5("git", ["show", "--no-color", "--unified=0", "--format=", sha], { encoding: "utf8", maxBuffer: 67108864 }), file = "", added = [], lineNo = 0, flush = () => {
            file && added.length && push(added.join(`
`), `${file}:~${lineNo}`, sha), added = [];
          };
          for (let l of diff.split(`
`)) {
            if (l.startsWith("+++ ")) {
              flush(), file = l.slice(4).replace(/^b\//, "");
              continue;
            }
            let h = /^@@ -\d+(?:,\d+)? \+(\d+)/.exec(l);
            if (h) {
              flush(), lineNo = Number(h[1]);
              continue;
            }
            l.startsWith("+") && !l.startsWith("+++") && added.push(l.slice(1));
          }
          flush();
        }
      } else if (flags.machine || flags["ai-configs"]) {
        source = flags.machine ? "machine" : "ai-config";
        let home = homedir(), known = [
          ".cursor/mcp.json",
          ".claude.json",
          ".claude/settings.json",
          ".codeium/windsurf/mcp_config.json",
          ".continue/config.json",
          ".continue/config.yaml",
          "Library/Application Support/Claude/claude_desktop_config.json",
          "AppData/Roaming/Claude/claude_desktop_config.json",
          ".config/Claude/claude_desktop_config.json",
          ".aws/credentials",
          ".npmrc",
          ".pypirc",
          ".netrc",
          ".docker/config.json",
          ".config/gh/hosts.yml",
          ".git-credentials"
        ].map((x) => join5(home, x));
        for (let f of known) if (existsSync5(f))
          try {
            push(readFileSync5(f, "utf8"), f.replace(home, "~"));
          } catch {
          }
        for (let x of [".cursor/mcp.json", ".vscode/mcp.json", ".mcp.json", ".claude/settings.local.json"]) {
          let f = resolve2(x);
          existsSync5(f) && push(readFileSync5(f, "utf8"), relative2(process.cwd(), f));
        }
        if (flags.machine) {
          let given = [...typeof flags.machine == "string" ? [flags.machine] : [], ...pos], roots2 = given.length ? given.map((x) => resolve2(x)) : [home];
          for (let root of roots2) walkEnv(root, 0, (f) => {
            try {
              push(readFileSync5(f, "utf8"), f.replace(home, "~"));
            } catch {
            }
          });
        }
      } else {
        let root = resolve2(pos[0] ?? ".");
        walk(root, (file) => push(readFileSync5(file, "utf8"), relative2(process.cwd(), file)));
      }
      if (process.env.CI && source === "repo" && (source = "ci"), flags.json) process.stdout.write(JSON.stringify(findings.map(({ hint: _h, fp: _f, ...f }) => f), null, 2) + `
`);
      else if (!findings.length) process.stdout.write(`no secrets found
`);
      else {
        for (let f of findings) process.stdout.write(`${f.file}${f.file.includes(":~") ? "" : `:${f.line}:${f.column}`}${f.commit ? ` (${f.commit.slice(0, 8)})` : ""}  ${f.name}  ${f.redacted}
`);
        process.stdout.write(`
${findings.length} possible secret(s). Move them into Keysquid and rotate any that were committed. Add "keysquid:ignore" to a line to allow it.
`);
      }
      if (report3 && findings.length) {
        let key2 = process.env.KEYSQUID_LEAK_KEY ?? die("set KEYSQUID_LEAK_KEY (make a report key on keysquid.com/app/leaks)"), base = (process.env.KEYSQUID_URL ?? "https://keysquid.com").replace(/\/$/, ""), repo = "";
        try {
          repo = execFileSync5("git", ["rev-parse", "--show-toplevel"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim().split(/[\\/]/).pop() ?? "";
        } catch {
        }
        let where = (f) => source === "machine" || source === "ai-config" ? `${hostname()}:${f.file}:${f.line}` : `${repo || "repo"}:${f.file.includes(":~") ? f.file : `${f.file}:${f.line}`}`, body = { source, findings: findings.map((f) => ({ rule: f.rule, name: f.name, location: where(f), commit: f.commit, hint: f.hint, fp: f.fp })) }, r = await fetch(`${base}/api/leaks`, { method: "POST", headers: { authorization: `Bearer ${key2}`, "content-type": "application/json" }, body: JSON.stringify(body) }), j = await r.json().catch(() => ({}));
        r.ok || die(`report failed: ${j.error ?? r.status}`), process.stdout.write(`reported to Keysquid: ${j.added ?? 0} new, ${j.matched ?? 0} matched to keys Keysquid manages${j.rotating ? `, rotating ${j.rotating} now` : ""}
`);
      }
      process.exit(findings.length ? 1 : 0);
    }
    case "import": {
      let from = String(flags.from ?? ""), rows = [];
      if (from === "dotenv")
        rows = parseDotenv(readFileSync5(String(flags.file ?? ".env"), "utf8"));
      else if (from === "doppler") {
        let tok = process.env.DOPPLER_TOKEN ?? die("set DOPPLER_TOKEN (a service token for the config to import)"), q = new URLSearchParams({ format: "json", ...flags["doppler-project"] ? { project: String(flags["doppler-project"]), config: String(flags["doppler-config"] ?? "") } : {} }), data = await api(`https://api.doppler.com/v3/configs/config/secrets/download?${q}`, { headers: { authorization: `Bearer ${tok}` } });
        rows = Object.entries(data).filter(([k]) => !k.startsWith("DOPPLER_")).map(([key2, value]) => ({ key: key2, value: String(value) }));
      } else if (from === "infisical") {
        let tok = process.env.INFISICAL_TOKEN ?? die("set INFISICAL_TOKEN (a machine identity access token)"), base = String(flags["infisical-url"] ?? "https://app.infisical.com").replace(/\/$/, ""), q = new URLSearchParams({ workspaceId: String(flags["infisical-project"] ?? die("--infisical-project <project id>")), environment: String(flags["infisical-env"] ?? "dev"), secretPath: String(flags["infisical-path"] ?? "/"), expandSecretReferences: "false" });
        rows = (await api(`${base}/api/v3/secrets/raw?${q}`, { headers: { authorization: `Bearer ${tok}` } })).secrets.map((x) => ({ key: x.secretKey, value: x.secretValue }));
      } else if (from === "vault") {
        let addr = (process.env.VAULT_ADDR ?? die("set VAULT_ADDR and VAULT_TOKEN")).replace(/\/$/, ""), tok = process.env.VAULT_TOKEN ?? die("set VAULT_TOKEN"), [mount, ...rest2] = String(flags["vault-path"] ?? die("--vault-path secret/app (KV v2 mount/path)")).split("/"), data = await api(`${addr}/v1/${mount}/data/${rest2.join("/")}`, { headers: { "x-vault-token": tok } });
        rows = Object.entries(data.data.data).map(([key2, value]) => ({ key: key2, value: typeof value == "string" ? value : JSON.stringify(value) }));
      } else die("keysquid import --from dotenv|infisical|doppler|vault --project <slug> --env <env> [--path /]");
      let { url, token } = await accessToken(), t = target(flags), n2 = 0;
      for (let r of rows) {
        if (!/^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/.test(r.key)) {
          process.stderr.write(`keysquid: skipped "${r.key}" (not a valid key name)
`);
          continue;
        }
        if (flags["dry-run"]) {
          process.stdout.write(`would import ${r.key}
`);
          continue;
        }
        await api(`${url}/v1/secrets/${encodeURIComponent(r.key)}?${new URLSearchParams(t)}`, { method: "PUT", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: JSON.stringify({ value: r.value, comment: `imported from ${from}` }) }), n2++;
      }
      process.stdout.write(`${flags["dry-run"] ? "checked" : "imported"} ${flags["dry-run"] ? rows.length : n2} secret(s) into ${t.project}/${t.env}${t.path}
`);
      return;
    }
    case "agent-vault": {
      let sub = pos[0];
      if (sub === "ca") {
        let proxy2 = String(flags.proxy ?? process.env.KEYSQUID_VAULT_URL ?? "");
        proxy2 || die("pass --proxy http://your-agent:8788"), process.stdout.write(await api(new URL("/ca.pem", proxy2).toString()));
        return;
      }
      sub !== "run" && die("usage: keysquid agent-vault run --bundle NAME [--ttl 60] [--label NAME] -- COMMAND\u2026");
      let bundle = String(flags.bundle ?? "");
      (!bundle || bundle === "true") && die("pass --bundle NAME (Keysquid \u2192 Agent Vault \u2192 Bundles)"), rest.length || die("give the command to run after --, e.g. -- claude");
      let { url, token } = await accessToken(), g = await api(`${url}/v1/vault/sessions`, {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: JSON.stringify({ bundle, ttlMinutes: flags.ttl ? Number(flags.ttl) : void 0, label: String(flags.label ?? rest[0].split(/[\\/]/).pop() ?? "agent") })
      });
      mkdirSync(CONFIG_DIR, { recursive: !0, mode: 448 });
      let caFile = join5(CONFIG_DIR, "agent-vault-ca.pem");
      writeFileSync2(caFile, g.caPem, { mode: 420 });
      let systemBundle = ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem", "/usr/local/etc/openssl/cert.pem", "/opt/homebrew/etc/openssl@3/cert.pem"].find((f) => existsSync5(f)), fullBundle = null;
      systemBundle && (fullBundle = join5(CONFIG_DIR, "agent-vault-bundle.pem"), writeFileSync2(fullBundle, readFileSync5(systemBundle, "utf8").trimEnd() + `
` + g.caPem, { mode: 420 }));
      let proxy = new URL(g.proxyUrl);
      proxy.username = "kw", proxy.password = g.token;
      let noProxy = ["localhost", "127.0.0.1", "::1", process.env.NO_PROXY, process.env.no_proxy].filter(Boolean).join(","), env = {
        ...process.env,
        ...g.env,
        HTTPS_PROXY: proxy.toString(),
        HTTP_PROXY: proxy.toString(),
        https_proxy: proxy.toString(),
        http_proxy: proxy.toString(),
        NO_PROXY: noProxy,
        no_proxy: noProxy,
        NODE_EXTRA_CA_CERTS: caFile,
        NODE_USE_ENV_PROXY: "1",
        KEYSQUID_VAULT_SESSION: g.sessionId,
        ...fullBundle ? { SSL_CERT_FILE: fullBundle, REQUESTS_CA_BUNDLE: fullBundle, CURL_CA_BUNDLE: fullBundle, GIT_SSL_CAINFO: fullBundle } : {}
      };
      delete env.KEYSQUID_CLIENT_SECRET, delete env.KEYSQUID_TOKEN, process.stderr.write(`keysquid: Agent Vault session for bundle \u201C${g.bundle}\u201D until ${new Date(g.expiresAt).toLocaleTimeString()}${Object.keys(g.env).length ? ` (placeholders: ${Object.keys(g.env).join(", ")})` : ""}
`), fullBundle || process.stderr.write("keysquid: no system CA bundle found; Node tools work, others may need the CA from `keysquid agent-vault ca`.\n");
      let child = spawn(rest[0], rest.slice(1), { stdio: "inherit", env, shell: process.platform === "win32" }), end = async (code) => {
        await fetch(`${url}/v1/vault/sessions/${g.sessionId}`, { method: "DELETE", headers: { authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(1e4) }).catch(() => {
        }), process.exit(code);
      };
      for (let sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => child.kill(sig));
      child.on("exit", (code) => {
        end(code ?? 1);
      }), child.on("error", (e) => {
        process.stderr.write(`keysquid: couldn't start ${rest[0]}: ${e.message}
`), end(127);
      });
      return;
    }
    case "version":
    case "--version":
      process.stdout.write(`keysquid ${CLI_VERSION}
`);
      return;
    default:
      process.stdout.write(HELP), cmd && !["help", "--help", "-h"].includes(cmd) && process.exit(1);
  }
}
var HELP = `keysquid: keep API keys out of your code and rotate them.

Usage: keysquid <command> [options]

Commands
  scan [dir]               Find API keys and passwords in files (no account needed)
  scan --staged            Check only what you're about to commit
  scan install-hook        Block commits that contain keys (git pre-commit hook)
  review                   AI code review of this branch: security holes, leaked keys, real bugs
  packages                 Find packages with known holes; --fix moves to safe versions
  login                    Connect this computer to your Keysquid agent
  run -- <command>         Run a command with your secrets as environment variables
  export                   Print secrets for one environment
  secrets                  List, get or set secrets in a project
  import                   Bring a .env file into Keysquid
  version                  Show the version

Run "keysquid scan --help", "keysquid packages --help" or "keysquid review --help" for options. Docs: https://keysquid.com/docs
`, SCAN_HELP = `keysquid scan: find API keys, tokens and passwords before they reach GitHub.

Usage
  keysquid scan [dir]          Scan a folder (default: the current one)
  keysquid scan --staged       Scan only staged changes (for pre-commit)
  keysquid scan install-hook   Add a git pre-commit hook that runs "keysquid scan --staged"
  keysquid scan --json         Machine-readable output
  keysquid scan --history      Scan every commit on every branch (deleted keys are still in history)
  keysquid scan --ai-configs   Scan AI tools' MCP configs and credential files on this computer
  keysquid scan --machine [dir] Same, plus every .env file in your projects (default: your home folder)
  keysquid scan --report       Also send the findings to Keysquid (needs KEYSQUID_LEAK_KEY): each is matched
                               to the managed key it is, so you can rotate it in one click. Only metadata is
                               sent (rule, place, last 4 characters, a one-way fingerprint), never a value.

Exit code 1 when something is found, so CI and git hooks stop.
Found values are never printed in full. Add "keysquid:ignore" to a line to allow it.
`, SKIP_DIRS = /* @__PURE__ */ new Set([".git", "node_modules", ".next", "dist", "build", "vendor", ".venv", "venv", "__pycache__", "target", ".terraform"]);
function walkEnv(dir, depth, fn) {
  if (depth > 5) return;
  let names;
  try {
    names = readdirSync(dir);
  } catch {
    return;
  }
  for (let name of names) {
    let p = join5(dir, name), st;
    try {
      st = statSync2(p);
    } catch {
      continue;
    }
    st.isDirectory() ? !SKIP_DIRS.has(name) && !/^(Library|AppData|\.cache|\.npm|\.cargo|\.rustup|\.local|\.Trash|Applications|Pictures|Music|Movies|snap)$/.test(name) && walkEnv(p, depth + 1, fn) : st.isFile() && st.size < 512 * 1024 && /^\.env(\..+)?$/.test(name) && !/\.(example|sample|template)$/.test(name) && fn(p);
  }
}
function walk(dir, fn) {
  for (let name of readdirSync(dir)) {
    let p = join5(dir, name), st;
    try {
      st = statSync2(p);
    } catch {
      continue;
    }
    st.isDirectory() ? SKIP_DIRS.has(name) || walk(p, fn) : st.isFile() && st.size < 2 * 1024 * 1024 && !/\.(png|jpe?g|gif|webp|ico|pdf|zip|gz|tgz|woff2?|ttf|mp4|lock)$/i.test(name) && fn(p);
  }
}
main().catch((e) => die(e.message));
export {
  CLI_VERSION
};
