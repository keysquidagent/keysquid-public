import { http, basic } from "../http";
import { IntegrationError, type ProviderDefinition } from "../types";

/**
 * Assisted rotation for social and sign-in platforms. None of them offers an API to
 * create a new app secret, so Keysquid reminds you, checks the value you paste where
 * the platform allows it, pushes it to every platform you mapped, and tells you when
 * it's safe to retire the old one. Nothing here can revoke for you.
 */

const noCreate = (name: string, where: string) => async () => {
  throw new IntegrationError(`${name} secrets are made in ${where}. Paste the new one in Keysquid.`);
};

export const metaApp: ProviderDefinition = {
  id: "meta-app",
  name: "Meta (Facebook, Instagram, Threads)",
  category: "devtools",
  color: "#0866FF",
  description: "Assisted: Meta has no API to reset an app secret. Keysquid reminds you, checks the new secret against your app, and pushes it everywhere.",
  docsUrl: "https://developers.facebook.com/docs/development/create-an-app/app-dashboard/basic-settings",
  mode: "assisted",
  connectFields: [{ key: "appId", label: "App ID", placeholder: "1234567890", required: true, help: "In the Meta App Dashboard → App settings → Basic. Not secret." }],
  secretFields: [],
  outputs: [{ key: "appSecret", label: "App secret", defaultEnv: "META_APP_SECRET" }],
  setup: [
    "When Keysquid reminds you, open the Meta App Dashboard → App settings → Basic → App secret → Reset.",
    "Meta switches to the new secret right away, so paste it in Keysquid straight after; Keysquid updates every platform and redeploys.",
    "Threads apps: use the Threads app secret from the same app (Use cases → Threads API → Settings).",
  ],
  minIntervalMinutes: 60 * 24 * 7,
  caution: "Resetting a Meta app secret takes effect immediately and logs out sessions made with the old one. Do it at a quiet moment and paste the new secret right away.",
  async validate({ config }) {
    if (!/^\d{5,20}$/.test(config.appId ?? "")) throw new IntegrationError("App ID should be the number from App settings → Basic.");
    return { account: `App ${config.appId}` };
  },
  create: noCreate("Meta app", "the Meta App Dashboard"),
  async revoke() {},
  async verify({ config }, values) {
    // An app access token is only issued for a matching app ID + secret.
    await http(`https://graph.facebook.com/oauth/access_token?${new URLSearchParams({ client_id: config.appId!, client_secret: values.appSecret!, grant_type: "client_credentials" })}`);
  },
  manualLimits: [{ title: "Reset the app secret", body: "Meta only lets you reset an app secret in the App Dashboard.", url: "https://developers.facebook.com/apps/", cta: "Open Meta apps" }],
};

export const tiktokApp: ProviderDefinition = {
  id: "tiktok-app",
  name: "TikTok for Developers",
  category: "devtools",
  color: "#111111",
  description: "Assisted: TikTok has no API to rotate a client secret. Keysquid reminds you, checks the new secret, and pushes it everywhere.",
  docsUrl: "https://developers.tiktok.com/doc/client-access-token-management",
  mode: "assisted",
  connectFields: [{ key: "clientKey", label: "Client key", placeholder: "aw…", required: true, help: "In the TikTok developer portal → your app → App details. Not secret." }],
  secretFields: [],
  outputs: [{ key: "clientSecret", label: "Client secret", defaultEnv: "TIKTOK_CLIENT_SECRET" }],
  setup: ["When reminded, open developers.tiktok.com → Manage apps → your app → Client secret → Reset, then paste the new secret here."],
  minIntervalMinutes: 60 * 24 * 7,
  async validate({ config }) {
    if (!config.clientKey) throw new IntegrationError("Add the client key.");
    return { account: config.clientKey };
  },
  create: noCreate("TikTok client", "the TikTok developer portal"),
  async revoke() {},
  async verify({ config }, values) {
    const { data } = await http<{ access_token?: string; error?: string; error_description?: string }>("https://open.tiktokapis.com/v2/oauth/token/", {
      method: "POST",
      form: { client_key: config.clientKey!, client_secret: values.clientSecret!, grant_type: "client_credentials" },
    });
    if (!data.access_token) throw new IntegrationError(`TikTok didn't accept this secret${data.error_description ? `: ${data.error_description}` : "."}`);
  },
  manualLimits: [{ title: "Reset the client secret", body: "TikTok only lets you reset a client secret in its developer portal.", url: "https://developers.tiktok.com/apps/", cta: "Open TikTok apps" }],
};

export const linkedinApp: ProviderDefinition = {
  id: "linkedin-app",
  name: "LinkedIn (reminders)",
  category: "devtools",
  color: "#0A66C2",
  description: "Assisted: LinkedIn lets you add a second client secret in the developer portal, so you can switch over with no downtime. Keysquid reminds you and pushes the new one everywhere.",
  docsUrl: "https://learn.microsoft.com/en-us/linkedin/shared/authentication/client-credentials-flow",
  mode: "assisted",
  connectFields: [{ key: "clientId", label: "Client ID", required: true, help: "In the LinkedIn developer portal → your app → Auth. Not secret." }],
  secretFields: [],
  outputs: [{ key: "clientSecret", label: "Client secret", defaultEnv: "LINKEDIN_CLIENT_SECRET" }],
  setup: [
    "When reminded, open linkedin.com/developers → your app → Auth → Generate a new client secret. The old one keeps working until you delete it.",
    "Paste the new secret here. Once every platform shows it, delete the old secret in LinkedIn.",
  ],
  minIntervalMinutes: 60 * 24 * 7,
  async validate({ config }) {
    if (!config.clientId) throw new IntegrationError("Add the client ID.");
    return { account: config.clientId };
  },
  create: noCreate("LinkedIn client", "the LinkedIn developer portal"),
  async revoke() {},
  manualLimits: [{ title: "Delete the old secret", body: "After the switch, delete the previous client secret in LinkedIn so it can't be used again.", url: "https://www.linkedin.com/developers/apps", cta: "Open LinkedIn apps" }],
};

export const xApp: ProviderDefinition = {
  id: "x-app",
  name: "X (Twitter) API",
  category: "devtools",
  color: "#000000",
  description: "Assisted: X has no API to regenerate app keys. Keysquid reminds you, checks the new API key and secret with X, and pushes them everywhere.",
  docsUrl: "https://docs.x.com/resources/fundamentals/authentication/oauth-2-0/application-only",
  mode: "assisted",
  connectFields: [],
  secretFields: [],
  outputs: [
    { key: "apiKey", label: "API key (consumer key)", defaultEnv: "X_API_KEY" },
    { key: "apiSecret", label: "API key secret", defaultEnv: "X_API_SECRET" },
  ],
  setup: [
    "When reminded, open the X developer portal → your app → Keys and tokens → API key and secret → Regenerate.",
    "X switches right away, so paste both values here straight after. Regenerate the Bearer token and access tokens too if your app uses them, and store them as separate keys.",
  ],
  minIntervalMinutes: 60 * 24 * 7,
  caution: "Regenerating X keys takes effect immediately. Paste the new values right away so your app isn't down for long.",
  async validate() {
    return {};
  },
  create: noCreate("X API", "the X developer portal"),
  async revoke() {},
  async verify(_c, values) {
    const { data } = await http<{ token_type?: string }>("https://api.x.com/oauth2/token", {
      method: "POST",
      headers: basic(values.apiKey!, values.apiSecret!),
      form: { grant_type: "client_credentials" },
    });
    if (data.token_type !== "bearer") throw new IntegrationError("X didn't accept this API key and secret.");
  },
  manualLimits: [{ title: "Regenerate keys", body: "X only lets you regenerate app keys in the developer portal.", url: "https://developer.x.com/en/portal/dashboard", cta: "Open X developer portal" }],
};

export const googleOauthClient: ProviderDefinition = {
  id: "google-oauth-client",
  name: "Google OAuth client",
  category: "cloud",
  color: "#4285F4",
  description: "Assisted: Google lets you add a second client secret and disable the old one in the Cloud Console, so you can switch with no downtime. Keysquid reminds you and pushes the new one everywhere.",
  docsUrl: "https://support.google.com/cloud/answer/15549257",
  mode: "assisted",
  connectFields: [{ key: "clientId", label: "Client ID", placeholder: "…apps.googleusercontent.com", required: true, help: "Google Cloud Console → Google Auth Platform → Clients. Not secret." }],
  secretFields: [],
  outputs: [{ key: "clientSecret", label: "Client secret", defaultEnv: "GOOGLE_CLIENT_SECRET" }],
  setup: [
    "When reminded, open Google Cloud Console → Google Auth Platform → Clients → your client → Add secret. Both secrets work at the same time.",
    "Paste the new secret here. Once every platform shows it, disable and then delete the old secret in Google.",
  ],
  minIntervalMinutes: 60 * 24 * 7,
  async validate({ config }) {
    if (!/\.apps\.googleusercontent\.com$/.test(config.clientId ?? "")) throw new IntegrationError("The client ID ends in .apps.googleusercontent.com.");
    return { account: config.clientId };
  },
  create: noCreate("Google OAuth client", "the Google Cloud Console"),
  async revoke() {},
  async verify(_c, values) {
    if (!/^GOCSPX-[\w-]{20,}$/.test(values.clientSecret ?? "") && (values.clientSecret ?? "").length < 20) throw new IntegrationError("That doesn't look like a Google client secret (they start with GOCSPX-).");
  },
  manualLimits: [{ title: "Disable the old secret", body: "After the switch, disable and delete the previous client secret in the Cloud Console.", url: "https://console.cloud.google.com/auth/clients", cta: "Open OAuth clients" }],
};

export const socialProviders: ProviderDefinition[] = [metaApp, tiktokApp, linkedinApp, xApp, googleOauthClient];

// ── Automatic: credentials that rotate with themselves ───────────────────────

async function linkedinToken(clientId: string, clientSecret: string): Promise<string> {
  const { data } = await http<{ access_token?: string; error_description?: string }>("https://www.linkedin.com/oauth/v2/accessToken", {
    method: "POST",
    form: { grant_type: "client_credentials", client_id: clientId, client_secret: clientSecret },
  });
  if (!data.access_token) throw new IntegrationError(`LinkedIn didn't issue an app token${data.error_description ? `: ${data.error_description}` : ""}. The app needs LinkedIn's client credentials (2-legged) access for automatic rotation; otherwise use "LinkedIn (reminders)".`);
  return data.access_token;
}
const LI = { "X-RestLi-Method": "action", "X-RestLi-Protocol-Version": "2.0.0" };
/** A non-secret label for a secret value (never the value itself). */
async function fingerprint(prefix: string, value: string): Promise<string> {
  const { createHash } = await import("node:crypto");
  return `${prefix}-${createHash("sha256").update(value).digest("hex").slice(0, 16)}`;
}

export const linkedinAuto: ProviderDefinition = {
  id: "linkedin-app-auto",
  name: "LinkedIn (automatic)",
  category: "devtools",
  color: "#0A66C2",
  description: "Automatic: Keysquid adds a new client secret through LinkedIn's API, pushes it everywhere, then deletes the old one. Both work during the switch, so there's no downtime.",
  docsUrl: "https://learn.microsoft.com/en-us/linkedin/shared/authentication/application-secret-management",
  mode: "automatic",
  usesCurrentValue: true,
  connectFields: [
    { key: "clientId", label: "Client ID", required: true, help: "LinkedIn developer portal → your app → Auth. Not secret." },
    { key: "clientSecret", label: "Current client secret", type: "password", secret: true, required: true, help: "The secret your app uses now. Keysquid uses it once to start, then rotates it." },
  ],
  secretFields: [],
  outputs: [{ key: "clientSecret", label: "Client secret", defaultEnv: "LINKEDIN_CLIENT_SECRET" }],
  setup: [
    "LinkedIn allows two secrets per app. If your app already has two, delete the unused one in the developer portal first.",
    "Automatic rotation needs the app to get an app token from LinkedIn (client credentials). If LinkedIn refuses, use \"LinkedIn (reminders)\" instead.",
  ],
  minIntervalMinutes: 60 * 24,
  async validate({ config, credential }) {
    if (!config.clientId) throw new IntegrationError("Add the client ID.");
    await linkedinToken(config.clientId, credential.clientSecret ?? "");
    return { account: config.clientId };
  },
  async create(ctx) {
    const current = ctx.current?.clientSecret || ctx.credential.clientSecret;
    if (!current) throw new IntegrationError("No current LinkedIn secret to start from.");
    const token = await linkedinToken(ctx.config.clientId!, current);
    const { data } = await http<{ value?: { client_secret?: string } }>("https://api.linkedin.com/v2/developerApplicationsSecurity?action=rollDeveloperApplicationSecret", {
      method: "POST",
      headers: { ...LI, authorization: `Bearer ${token}` },
      json: {},
    }).catch((e: Error) => {
      throw new IntegrationError(/500/.test(e.message) ? "LinkedIn refused a new secret. The app probably has two secrets already: delete the unused one in the developer portal, then try again." : e.message);
    });
    const secret = data.value?.client_secret;
    if (!secret) throw new IntegrationError("LinkedIn didn't return a new secret.");
    return { values: { clientSecret: secret }, externalId: await fingerprint("linkedin-secret", secret) };
  },
  async revoke(ctx, version) {
    const old = version.values?.clientSecret;
    if (!old) throw new IntegrationError("Your agent can't read the old secret, so it can't delete it. Delete it in the LinkedIn developer portal.");
    const now = ctx.current?.clientSecret || ctx.credential.clientSecret;
    if (!now || now === old) throw new IntegrationError("Won't delete the secret your apps use now.");
    const token = await linkedinToken(ctx.config.clientId!, now);
    await http("https://api.linkedin.com/v2/developerApplicationsSecurity?action=removeDeveloperApplicationSecret", {
      method: "POST",
      headers: { ...LI, authorization: `Bearer ${token}` },
      json: { secret: old },
      retry: true,
    });
  },
  async verify(ctx, values) {
    await linkedinToken(ctx.config.clientId!, values.clientSecret!);
  },
};

export const xBearer: ProviderDefinition = {
  id: "x-bearer",
  name: "X (Twitter) Bearer token",
  category: "devtools",
  color: "#000000",
  description: "Automatic: Keysquid retires your app-only Bearer token and gets a new one from X, then pushes it everywhere. X only allows one Bearer token at a time, so calls fail for the minute until your app redeploys.",
  docsUrl: "https://docs.x.com/fundamentals/authentication/guides/authentication-best-practices",
  mode: "automatic",
  usesCurrentValue: true,
  connectFields: [
    { key: "apiKey", label: "API key (consumer key)", type: "password", secret: true, required: true },
    { key: "apiSecret", label: "API key secret", type: "password", secret: true, required: true, help: "Used only to get Bearer tokens. Rotate these in the X portal (\"X (Twitter) API\" reminders)." },
  ],
  secretFields: [],
  outputs: [{ key: "bearerToken", label: "Bearer token", defaultEnv: "X_BEARER_TOKEN" }],
  setup: ["X issues one app-only Bearer token at a time: retiring it is what makes a new one. Pick a quiet time and turn on redeploy so the gap is short."],
  minIntervalMinutes: 60 * 24,
  caution: "X has no overlap for Bearer tokens: the old one stops when the new one is made, so requests fail until your app has redeployed (usually about a minute).",
  async validate({ credential }) {
    await http("https://api.x.com/oauth2/token", { method: "POST", headers: basic(credential.apiKey!, credential.apiSecret!), form: { grant_type: "client_credentials" } });
    return {};
  },
  async create(ctx) {
    const auth = basic(ctx.credential.apiKey!, ctx.credential.apiSecret!);
    let old = ctx.current?.bearerToken;
    if (!old) {
      // First rotation: X returns the token that exists now; retire that one.
      const { data } = await http<{ access_token?: string }>("https://api.x.com/oauth2/token", { method: "POST", headers: auth, form: { grant_type: "client_credentials" } });
      old = data.access_token;
    }
    if (old) await http("https://api.x.com/oauth2/invalidate_token", { method: "POST", headers: auth, form: { access_token: old } });
    const { data } = await http<{ access_token?: string; token_type?: string }>("https://api.x.com/oauth2/token", { method: "POST", headers: auth, form: { grant_type: "client_credentials" } });
    if (!data.access_token || data.access_token === old) throw new IntegrationError("X didn't issue a new Bearer token.");
    return { values: { bearerToken: data.access_token }, externalId: await fingerprint("x-bearer", data.access_token) };
  },
  // Already retired in create(): X keeps only one Bearer token per app.
  async revoke() {},
  // Not verified with an API call: X bills reads per request, and a new token from oauth2/token is already proof.
};

socialProviders.push(linkedinAuto, xBearer);
