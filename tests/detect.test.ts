/** Smart setup: key detection rules, and the scan rules that share their patterns. */
import { describe, expect, it } from "vitest";
import { detect, detectAll, DETECT_RULES, KEY_ID_RE, looksLikeKey, PLACEHOLDER } from "@/integrations/detect";
import { CREDENTIAL_URL_SQL, isSettingName, SECRETISH_SQL, SETTING_NAME_SQL } from "@/integrations/detect/settings";
import { providers, getProvider } from "@/integrations/registry";
import { RULES, scanText } from "@/lib/scan/rules";

const rand = (n: number, alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") => {
  let s = "";
  for (let i = 0; i < n; i++) s += alphabet[(i * 7 + 3 * i * i + 11) % alphabet.length];
  return s;
};
const hex = (n: number) => rand(n, "0123456789abcdef");

/** One realistic sample per value pattern (rule id → [env name, value]). */
const SAMPLES: Record<string, [string, string]> = {
  "x-bearer": ["X_BEARER_TOKEN", "AAAAAAAAAAAAAAAAAAAAAFakeFakeFake0123456789abcdefFAKEtokenForTestsOnly0987"],
  openai: ["OPENAI_API_KEY", `sk-proj-${rand(48)}`],
  anthropic: ["ANTHROPIC_API_KEY", `sk-ant-api03-${rand(95)}`],
  openrouter: ["OPENROUTER_API_KEY", `sk-or-v1-${hex(64)}`],
  gemini: ["GEMINI_API_KEY", `AIza${rand(35)}`],
  pinecone: ["PINECONE_API_KEY", `pcsk_${rand(50)}`],
  "aws-iam": ["AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLQ"],
  cloudflare: ["CLOUDFLARE_API_TOKEN", `cfut_${rand(44)}`],
  supabase: ["SUPABASE_SECRET_KEY", `sb_secret_${rand(30)}`],
  postgres: ["DATABASE_URL", "postgres://app:Sup3rS3cretPw@db.example.com:5432/app"],
  "mongodb-atlas": ["MONGODB_URI", "mongodb+srv://app:Sup3rS3cret@cluster0.abcde.mongodb.net/app"],
  "mongodb-credentials": ["MONGO_URL", "mongodb://app:Sup3rS3cret@mongo.internal:27017/app"],
  "mysql-credentials": ["MYSQL_URL", "mysql://app:Sup3rS3cret@mysql.internal:3306/app"],
  "redis-credentials": ["REDIS_URL", "rediss://default:Sup3rS3cret@redis.internal:6379"],
  twilio: ["TWILIO_API_KEY", `SK${hex(32)}`],
  sendgrid: ["SENDGRID_API_KEY", `SG.${rand(22)}.${rand(43)}`],
  resend: ["RESEND_API_KEY", `re_${rand(8)}_${rand(24)}`],
  mailgun: ["MAILGUN_API_KEY", `key-${hex(32)}`],
  alchemy: ["ALCHEMY_RPC_URL", `https://eth-mainnet.g.alchemy.com/v2/${rand(32)}`],
  quicknode: ["RPC_URL", `https://snowy-dawn.quiknode.pro/${rand(40)}/`],
  stripe: ["STRIPE_SECRET_KEY", `sk_live_${rand(30)}`],
  "fireworks-api-key": ["FIREWORKS_API_KEY", `fw_${rand(30)}`],
  "gcp-service-account-key": ["GOOGLE_APPLICATION_CREDENTIALS_JSON", JSON.stringify({ type: "service_account", project_id: "p", private_key_id: hex(40), private_key: `-----BEGIN PRIVATE KEY-----\n${rand(200)}\n-----END PRIVATE KEY-----\n` })],
  "databricks-service-principal-secret": ["DATABRICKS_CLIENT_SECRET", `dose${hex(36)}`],
  "convex-access-key": ["CONVEX_DEPLOY_KEY", `prod:happy-otter-123|${rand(60)}`],
  "dbt-service-token": ["DBT_CLOUD_API_TOKEN", `dbtc_${rand(50)}`],
  "azure-client-secret": ["AZURE_CLIENT_SECRET", `abc8Q~${rand(34)}`],
  "github-token": ["GITHUB_TOKEN", `ghp_${rand(36)}`],
  "gitlab-token": ["GITLAB_TOKEN", `glpat-${rand(20)}`],
  "slack-token": ["SLACK_BOT_TOKEN", `xoxb-${rand(40)}`],
  "slack-webhook": ["SLACK_WEBHOOK_URL", `https://hooks.slack.com/services/T0ABC/B0DEF/${rand(24)}`],
  "stripe-webhook": ["STRIPE_WEBHOOK_SECRET", `whsec_${rand(32)}`],
  "vercel-token": ["VERCEL_TOKEN", `vcp_${rand(30)}`],
  "netlify-token": ["NETLIFY_AUTH_TOKEN", `nfp_${rand(40)}`],
  "heroku-token": ["HEROKU_API_KEY", `HRKU-${rand(40)}`],
  "digitalocean-token": ["DIGITALOCEAN_TOKEN", `dop_v1_${hex(64)}`],
  "fly-token": ["FLY_API_TOKEN", `FlyV1 fm2_${rand(60)}`],
  "render-token": ["RENDER_API_KEY", `rnd_${rand(32)}`],
  "doppler-token": ["DOPPLER_TOKEN", `dp.st.${rand(44)}`],
  "vault-token": ["VAULT_TOKEN", `hvs.${rand(30)}`],
  npm: ["NPM_TOKEN", `npm_${rand(36)}`],
  pypi: ["PYPI_TOKEN", `pypi-AgEIcHlwaS5vcmc${rand(60)}`],
  huggingface: ["HF_TOKEN", `hf_${rand(36)}`],
  "trigger-dev": ["TRIGGER_SECRET_KEY", `tr_prod_${rand(24)}`],
  "terraform-cloud": ["TF_API_TOKEN", `${rand(14)}.atlasv1.${rand(70)}`],
  circleci: ["CIRCLECI_TOKEN", `CCIPAT_${rand(30)}`],
  "databricks-token": ["DATABRICKS_TOKEN", `dapi${hex(32)}`],
  "supabase-pat": ["SUPABASE_ACCESS_TOKEN", `sbp_${hex(40)}`],
  sentry: ["SENTRY_AUTH_TOKEN", `sntrys_${rand(60)}`],
  "private-key": ["SIGNING_KEY", `-----BEGIN PRIVATE KEY-----\n${rand(120)}\n-----END PRIVATE KEY-----`],
};

describe("detection rules", () => {
  it("every value rule recognises its sample, by value, under a neutral name too", () => {
    for (const r of DETECT_RULES.filter((x) => x.values?.length)) {
      const s = SAMPLES[r.id];
      expect(s, `sample for ${r.id}`).toBeTruthy();
      const d = detect(s![0], s![1]);
      expect(d.ruleId, r.id).toBe(r.id);
      expect(d.kind).toBe("key");
      expect(d.confidence).toBe("value");
      // The value itself decides, whatever the variable is called.
      expect(detect("SOMETHING_ELSE", s![1]).ruleId, `${r.id} by value`).toBe(r.id);
    }
  });

  it("never returns the value, and hints at most four characters", () => {
    for (const [name, value] of Object.values(SAMPLES)) {
      const d = detect(name, value);
      const json = JSON.stringify(d);
      expect(json).not.toContain(value);
      expect(json).not.toContain(value.slice(0, 12));
      if (d.hint) expect(d.hint).toMatch(/^…[A-Za-z0-9_-]{4}$/);
    }
  });

  it("ignores placeholders and examples", () => {
    for (const v of ["", "your-openai-key", "changeme", "xxxxxxxx", "********", "<your key>", "${OPENAI_API_KEY}", "sk-proj-...", "example-key-123", "replace_me"]) {
      expect(detect("OPENAI_API_KEY", v).kind, v).not.toBe("key");
    }
    expect(PLACEHOLDER.test("x8Kp2Lq9Zr4Tw7Yb1Nc6Vd3Hf5Jg0Ms")).toBe(false);
  });

  it("matches by name when the platform hides the value", () => {
    expect(detect("OPENAI_API_KEY", null)).toMatchObject({ kind: "key", ruleId: "openai", confidence: "name", hint: null });
    expect(detect("STRIPE_SECRET_KEY", null)).toMatchObject({ kind: "key", providerId: "stripe" });
    expect(detect("SOMETHING_TOKEN", null).kind).toBe("unknown");
    expect(detect("FEATURE_FLAG", null).kind).toBe("setting");
  });

  it("maps multi-output keys and keeps companions (and admin keys) out of rotation", () => {
    expect(detect("TWILIO_API_SECRET", hex(32))).toMatchObject({ ruleId: "twilio", output: "secret" });
    expect(detect("TWILIO_API_KEY", `SK${hex(32)}`)).toMatchObject({ ruleId: "twilio", output: "sid" });
    expect(detect("TWILIO_ACCOUNT_SID", `AC${hex(32)}`)).toMatchObject({ ruleId: "twilio", companion: true, kind: "setting" });
    expect(detect("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzq9aKdYqWb")).toMatchObject({ ruleId: "aws-iam", output: "secretAccessKey" });
    expect(detect("OPENAI_ADMIN_KEY", `sk-admin-${rand(40)}`)).toMatchObject({ ruleId: "openai", companion: true });
  });

  it("classifies plain settings, publishable keys and unknown secrets", () => {
    expect(detect("NODE_ENV", "production").kind).toBe("setting");
    expect(detect("NEXT_PUBLIC_APP_URL", "https://example.com").kind).toBe("setting");
    expect(detect("STRIPE_PUBLISHABLE_KEY", `pk_live_${rand(30)}`).kind).toBe("setting");
    expect(detect("SESSION_SECRET", rand(32)).kind).toBe("unknown");
    expect(detect("APP_SALT", "x8Kp2Lq9Zr4T").kind).toBe("unknown");
    expect(detectAll([{ key: "PORT", value: "3000" }])[0]!.kind).toBe("setting");
  });

  it("settings are decided by name, the same way in JS and in SQL", () => {
    const re = new RegExp(SETTING_NAME_SQL);
    const secretish = new RegExp(SECRETISH_SQL);
    const credUrl = new RegExp(CREDENTIAL_URL_SQL);
    for (const n of ["NODE_ENV", "PORT", "NEXT_PUBLIC_API_URL", "VITE_SENTRY_DSN_PUBLIC", "NEXT_PUBLIC_MAPBOX_TOKEN", "VITE_STRIPE_API_KEY", "DATABASE_URL", "TZ", "OPENAI_API_KEY", "STORAGE_DIR", "AI_MODEL", "ADMIN_EMAILS", "STRIPE_PRICE_STARTER", "MAIL_FROM", "GOOGLE_CLIENT_ID", "ENABLE_SIGNUPS", "REDIS_URL", "GOOGLE_CLIENT_SECRET", "SLACK_WEBHOOK_URL", "FOO"]) {
      expect(re.test(n) && !secretish.test(n) && !credUrl.test(n), n).toBe(isSettingName(n));
    }
    expect(isSettingName("NEXT_PUBLIC_MAPBOX_TOKEN")).toBe(false);
    // Key-like names count as secrets whatever their prefix (no free storage by renaming).
    for (const n of ["VITE_STRIPE_API_KEY", "NEXT_PUBLIC_SUPABASE_ANON_KEY", "PUBLIC_AUTH_SECRET", "VITE_DB_PASSWORD"]) expect(isSettingName(n), n).toBe(false);
  });

  it("every provider id in the rules is in the registry (or flagged as a service Keysquid can't rotate)", () => {
    for (const r of DETECT_RULES) {
      if (r.providerId === null) continue;
      expect(getProvider(r.providerId), r.id).toBeTruthy();
    }
    const ids = DETECT_RULES.map((r) => r.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("every automatic provider has a rule", () => {
    const EXCEPTIONS = new Set(["generated"]); // nothing to detect: Keysquid makes the value itself
    const covered = new Set(DETECT_RULES.map((r) => r.providerId));
    const missing = providers.filter((p) => p.mode === "automatic" && !EXCEPTIONS.has(p.id) && !covered.has(p.id)).map((p) => p.id);
    expect(missing).toEqual([]);
  });

  it("connect links are https; stored keys only ever fill secret fields (settings only non-secret, non-URL ones)", () => {
    for (const r of DETECT_RULES) {
      expect(r.connect.url, r.id).toMatch(/^https:\/\//);
      if (!r.providerId) continue;
      const fields = new Map(getProvider(r.providerId)!.connectFields.map((f) => [f.key, f]));
      for (const m of r.selfConnect?.map ?? []) for (const f of m.fields) expect(fields.get(f)?.secret, `${r.id}.${f} must be secret`).toBe(true);
      for (const c of r.selfConnect?.config ?? []) {
        expect(fields.has(c.field), `${r.id}.${c.field}`).toBe(true);
        expect(!fields.get(c.field)!.secret && fields.get(c.field)!.type !== "url", `${r.id}.${c.field} must be a plain setting`).toBe(true);
      }
      for (const p of r.prefill ?? []) {
        expect(fields.has(p.field), `${r.id}.${p.field}`).toBe(true);
        expect(fields.get(p.field)!.type, `${r.id}.${p.field}`).not.toBe("url");
      }
    }
  });

  it("filler and examples are placeholders, not keys", () => {
    for (const [n, v] of [
      ["OPENAI_API_KEY", "sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxx"],
      ["OPENAI_API_KEY", "sk-proj-XXXXXXXXXXXXXXXXXXXXXXXX"],
      ["STRIPE_SECRET_KEY", "sk_test_XXXXXXXXXXXXXXXXXXXXXXXX"],
      ["GITHUB_TOKEN", "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"],
      ["AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"],
      ["AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"],
      ["API_TOKEN", "aaaaaaaaaaaaaaaaaaaaaaaa"],
    ] as const) {
      expect(detect(n, v).kind, v).not.toBe("key");
    }
  });

  it("a URL without a password has nothing to rotate", () => {
    expect(detect("REDIS_URL", "redis://localhost:6379").kind).not.toBe("key");
    expect(detect("DATABASE_URL", "postgres://localhost/db").kind).not.toBe("key");
    // Local and template connection strings aren't production credentials.
    for (const v of ["postgres://user:password@localhost:5432/db", "postgresql://postgres:postgres@localhost:5432/app", "postgres://USER:PASSWORD@HOST:5432/DB"]) expect(detect("DATABASE_URL", v).kind, v).not.toBe("key");
  });

  it("brands Postgres by host and never hints connection strings or short values", () => {
    const neon = detect("DATABASE_URL", "postgresql://acme_owner:npg_8xKq2LmZ4vRt@ep-cool-river-a1b2c3d4.eu-central-1.aws.neon.tech/acme?sslmode=require");
    expect(neon).toMatchObject({ ruleId: "postgres", hint: null });
    expect(neon.service?.name).toBe("Neon");
    expect(neon.service?.icon).toBe("neon");
    expect(detect("DATABASE_URL", SAMPLES.postgres![1]).service?.name).toBe("PostgreSQL");
    expect(detect("TWILIO_API_KEY", `SK${hex(32)}`).hint).toMatch(/^…/);
    // Anything under 24 characters gets no hint.
    for (const [n, v] of Object.values(SAMPLES)) if (v.length < 24) expect(detect(n, v).hint, n).toBeNull();
  });

  it("refuses a key pasted where its ID belongs, but accepts ID shapes", () => {
    for (const k of [SAMPLES.openai![1], SAMPLES.stripe![1], SAMPLES.anthropic![1], SAMPLES.resend![1], `${rand(30)}+/${rand(10)}`]) expect(looksLikeKey(k), k.slice(0, 12)).toBe(true);
    for (const id of ["key_abc123", "apikey_01ABCDEF", "AKIAIOSFODNN7EXAMPLQ", `SK${hex(32)}`, "3f2a9b1c4d5e6f708192a3b4c5d6e7f8", "8c5b3e2a-1f4d-4e6a-9b7c-2d1e0f9a8b7c"]) {
      expect(looksLikeKey(id), id).toBe(false);
      expect(KEY_ID_RE.test(id), id).toBe(true);
    }
    expect(KEY_ID_RE.test("has space")).toBe(false);
  });
});

describe("keysquid scan still works (patterns come from the detection rules)", () => {
  it("has every rule, with unique ids", () => {
    const ids = RULES.map((r) => r.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of ["openai", "anthropic", "stripe", "github-pat", "sendgrid", "generic", "db-url", "jwt"]) expect(ids).toContain(id);
  });
  it("finds keys in text and redacts them", () => {
    const text = [`OPENAI_API_KEY=${SAMPLES.openai![1]}`, `const s = "${SAMPLES.stripe![1]}";`, "PORT=3000", `token = "${SAMPLES["github-token"]![1]}" # keysquid:ignore`].join("\n");
    const f = scanText(text);
    expect(f.map((x) => x.rule)).toEqual(["openai", "stripe"]);
    expect(JSON.stringify(f)).not.toContain(SAMPLES.openai![1]);
  });

  it("finds Keysquid's own agent and identity tokens (and pre-rename r8 ones)", () => {
    for (const t of [`kwa_${rand(43)}`, `kwi_123e4567-e89b-12d3-a456-426614174000.${rand(43)}`, `r8a_${rand(43)}`]) {
      expect(scanText(`KEYSQUID_TOKEN=${t}`).map((x) => x.rule)).toEqual(["keysquid"]);
    }
  });
});
