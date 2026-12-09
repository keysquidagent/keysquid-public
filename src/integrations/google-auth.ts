import { createSign } from "node:crypto";
import { http } from "./http";
import { IntegrationError } from "./types";

type ServiceAccount = { client_email: string; private_key: string; project_id?: string; token_uri?: string };

export function parseServiceAccount(json: string): ServiceAccount {
  let sa: ServiceAccount;
  try {
    sa = JSON.parse(json);
  } catch {
    throw new IntegrationError("The service account key isn't valid JSON.");
  }
  if (!sa.client_email || !sa.private_key) throw new IntegrationError("The service account JSON is missing client_email or private_key.");
  return sa;
}

function b64url(input: Buffer | string) {
  return Buffer.from(input).toString("base64url");
}

/** OAuth 2.0 JWT-bearer flow for Google service accounts. */
export async function googleAccessToken(saJson: string, scope = "https://www.googleapis.com/auth/cloud-platform"): Promise<string> {
  const sa = parseServiceAccount(saJson);
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claims = b64url(JSON.stringify({ iss: sa.client_email, scope, aud: "https://oauth2.googleapis.com/token", iat: now, exp: now + 600 }));
  const signer = createSign("RSA-SHA256");
  signer.update(`${header}.${claims}`);
  const sig = signer.sign(sa.private_key).toString("base64url");
  const { data } = await http<{ access_token: string }>("https://oauth2.googleapis.com/token", {
    method: "POST",
    form: { grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: `${header}.${claims}.${sig}` },
    retry: true,
    redact: [sa.private_key],
  });
  return data.access_token;
}

/** Poll a Google long-running operation until done. */
export async function waitForOperation<T>(url: string, token: string, timeoutMs = 60_000): Promise<T> {
  const start = Date.now();
  let delay = 500;
  for (;;) {
    const { data } = await http<{ done?: boolean; error?: { message: string }; response?: T }>(url, { headers: { authorization: `Bearer ${token}` } });
    if (data.done) {
      if (data.error) throw new IntegrationError(`Google operation failed: ${data.error.message}`);
      return data.response as T;
    }
    if (Date.now() - start > timeoutMs) throw new IntegrationError("Timed out waiting for Google to finish the operation.", undefined, true);
    await new Promise((r) => setTimeout(r, delay));
    delay = Math.min(delay * 2, 5000);
  }
}
