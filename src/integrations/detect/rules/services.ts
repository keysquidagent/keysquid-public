import type { DetectRule } from "../types";

/**
 * Services Keysquid recognises but can't rotate (yet). Their keys are stored
 * and grouped under the right logo, and the user is reminded to rotate them.
 */
const svc = (r: Omit<DetectRule, "providerId" | "connect"> & { docs: string }): DetectRule => {
  const { docs, ...rest } = r;
  return { ...rest, providerId: null, connect: { url: docs, label: "Open docs", field: "" } };
};

export const services: DetectRule[] = [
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
  svc({ id: "private-key", service: { name: "Private key", color: "#4A4F66", icon: "custom" }, values: [/(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [^-]*-----)/], docs: "https://keysquid.com/docs/custom" }),
];
