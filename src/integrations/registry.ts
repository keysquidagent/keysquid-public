import type { DestinationDefinition, ProviderDefinition } from "./types";
import { anthropic, gemini, openai, openrouter, pinecone } from "./providers/ai";
import { awsIam, cloudflare, customAssisted, generated, githubApp, mongodbAtlas, postgresRole, stripeAssisted, supabase } from "./providers/cloud";
import { datadog, mailgun, resend, sendgrid, twilio } from "./providers/comms";
import { alchemy, quicknode } from "./providers/web3";
import { coolify, digitalocean, fly, heroku, netlify, railway, render, vercel } from "./destinations/paas";
import { wave2Destinations } from "./destinations/wave2";
import { keysquidSecrets } from "./destinations/internal";
import { wave2Providers } from "./providers/wave2";
import { wave3Providers } from "./providers/wave3";
import { socialProviders } from "./providers/social";
import { awsSecretsManager, cloudflareWorkers, doppler, githubActions, googleSecretManager, infisical, kubernetes, supabaseFunctions, vault } from "./destinations/stores";

export const providers: ProviderDefinition[] = [
  openai, openrouter, gemini, anthropic, pinecone,
  awsIam, cloudflare, githubApp, supabase, postgresRole, mongodbAtlas,
  twilio, sendgrid, resend, mailgun, datadog,
  alchemy, quicknode,
  generated, stripeAssisted, customAssisted,
  ...wave2Providers,
  ...wave3Providers,
  ...socialProviders,
];

export const destinations: DestinationDefinition[] = [
  railway, render, vercel, netlify, fly, heroku, digitalocean, coolify,
  githubActions, cloudflareWorkers, supabaseFunctions, doppler, infisical, vault, awsSecretsManager, googleSecretManager, kubernetes,
  ...wave2Destinations,
  keysquidSecrets,
];

const P = new Map(providers.map((p) => [p.id, p]));
const D = new Map(destinations.map((d) => [d.id, d]));
export const getProvider = (id: string) => P.get(id);
export const getDestination = (id: string) => D.get(id);
