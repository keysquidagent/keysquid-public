/**
 * Runs in the page itself (world MAIN, before the page's own scripts) and answers navigator.credentials.create/get
 * for passkeys with Keysquid when the person agrees. It holds nothing secret and decides nothing:
 *
 *   page → this script → (DOM event) → Keysquid's content script → background → back the same way
 *
 * The content script shows the "Save a passkey / Sign in with a passkey" dialog; the background checks the site
 * from the browser's own record of the frame and does the cryptography. When Keysquid doesn't answer (not
 * installed in this frame, locked, nothing saved, "Use another device"), the browser's own passkey prompt opens,
 * exactly as without Keysquid. Conditional (autofill) requests always go to the browser.
 */
(() => {
  const creds = navigator.credentials as CredentialsContainer | undefined;
  if (!creds || !window.isSecureContext || typeof PublicKeyCredential === "undefined") return;
  const nativeCreate = creds.create.bind(creds);
  const nativeGet = creds.get.bind(creds);
  const REQ = "keysquid-passkey-request";
  const RES = "keysquid-passkey-response";

  const b64u = (u: Uint8Array) => {
    let s = "";
    for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]!);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const buf = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0)).buffer;
  const fromSource = (v: BufferSource) => b64u(ArrayBuffer.isView(v) ? new Uint8Array(v.buffer, v.byteOffset, v.byteLength) : new Uint8Array(v));

  type Answer = { result?: Record<string, unknown>; fallback?: boolean; error?: string };
  let seq = 0;
  function ask(kind: "create" | "get", req: Record<string, unknown>, signal?: AbortSignal | null): Promise<Answer> {
    return new Promise((resolve) => {
      const id = `${Date.now().toString(36)}-${++seq}-${Math.random().toString(36).slice(2)}`;
      let acked = false;
      const done = (a: Answer) => {
        document.removeEventListener(RES, onRes);
        signal?.removeEventListener("abort", onAbort);
        window.clearTimeout(timer);
        resolve(a);
      };
      const onRes = (e: Event) => {
        let d: Answer & { id?: string; ack?: boolean };
        try {
          d = JSON.parse(String((e as CustomEvent).detail));
        } catch {
          return;
        }
        if (d.id !== id) return;
        if (d.ack) acked = true;
        else done(d);
      };
      const onAbort = () => {
        document.dispatchEvent(new CustomEvent(REQ, { detail: JSON.stringify({ id, cancel: true }) }));
        done({ error: "AbortError" });
      };
      if (signal?.aborted) return resolve({ error: "AbortError" });
      document.addEventListener(RES, onRes);
      signal?.addEventListener("abort", onAbort);
      // No answer at all (Keysquid isn't running in this frame yet): the browser's own prompt.
      const timer = window.setTimeout(() => !acked && done({ fallback: true }), 1200);
      document.dispatchEvent(new CustomEvent(REQ, { detail: JSON.stringify({ id, kind, req }) }));
    });
  }

  const fail = (name: string) => new DOMException(name === "InvalidStateError" ? "A passkey for this account is already saved." : name === "SecurityError" ? "This website can't use that passkey domain." : name === "AbortError" ? "The request was cancelled." : "The request was not allowed.", name);

  function credential(r: Record<string, unknown>, kind: "create" | "get"): PublicKeyCredential {
    const res = r.response as Record<string, string | number | string[]>;
    const response =
      kind === "create"
        ? Object.create(AuthenticatorAttestationResponse.prototype, {
            clientDataJSON: { value: buf(res.clientDataJSON as string), enumerable: true },
            attestationObject: { value: buf(res.attestationObject as string), enumerable: true },
            getTransports: { value: () => [...(res.transports as string[])] },
            getAuthenticatorData: { value: () => buf(res.authenticatorData as string) },
            getPublicKey: { value: () => buf(res.publicKey as string) },
            getPublicKeyAlgorithm: { value: () => -7 },
          })
        : Object.create(AuthenticatorAssertionResponse.prototype, {
            clientDataJSON: { value: buf(res.clientDataJSON as string), enumerable: true },
            authenticatorData: { value: buf(res.authenticatorData as string), enumerable: true },
            signature: { value: buf(res.signature as string), enumerable: true },
            userHandle: { value: buf(res.userHandle as string), enumerable: true },
          });
    const json = { id: r.id, rawId: r.rawId, type: "public-key", authenticatorAttachment: "platform", clientExtensionResults: r.clientExtensionResults, response: res };
    return Object.create(PublicKeyCredential.prototype, {
      id: { value: r.id, enumerable: true },
      rawId: { value: buf(r.rawId as string), enumerable: true },
      type: { value: "public-key", enumerable: true },
      authenticatorAttachment: { value: "platform", enumerable: true },
      response: { value: response, enumerable: true },
      getClientExtensionResults: { value: () => JSON.parse(JSON.stringify(r.clientExtensionResults ?? {})) },
      toJSON: { value: () => JSON.parse(JSON.stringify(json)) },
    }) as PublicKeyCredential;
  }

  const create = async function (options?: CredentialCreationOptions): Promise<Credential | null> {
    const pk = options?.publicKey;
    if (!pk || (options as { mediation?: string }).mediation === "conditional" || !pk.pubKeyCredParams?.some((p) => p.alg === -7)) return nativeCreate(options);
    const req = {
      rpId: pk.rp.id ?? location.hostname,
      rpName: pk.rp.name,
      user: { id: fromSource(pk.user.id), name: pk.user.name, displayName: pk.user.displayName },
      challenge: fromSource(pk.challenge),
      exclude: (pk.excludeCredentials ?? []).map((c) => fromSource(c.id)),
    };
    const a = await ask("create", req, options?.signal);
    if (a.fallback) return nativeCreate(options);
    if (a.error || !a.result) throw fail(a.error ?? "NotAllowedError");
    return credential(a.result, "create");
  };
  const get = async function (options?: CredentialRequestOptions): Promise<Credential | null> {
    const pk = options?.publicKey;
    if (!pk || options?.mediation === "conditional") return nativeGet(options);
    const req = { rpId: pk.rpId ?? location.hostname, challenge: fromSource(pk.challenge), allow: (pk.allowCredentials ?? []).map((c) => fromSource(c.id)) };
    const a = await ask("get", req, options?.signal);
    if (a.fallback) return nativeGet(options);
    if (a.error || !a.result) throw fail(a.error ?? "NotAllowedError");
    return credential(a.result, "get");
  };
  try {
    Object.defineProperty(creds, "create", { value: create, configurable: true, writable: true });
    Object.defineProperty(creds, "get", { value: get, configurable: true, writable: true });
  } catch {
    /* the page froze navigator.credentials: the browser's own prompt stays in charge */
  }
})();

export {};
