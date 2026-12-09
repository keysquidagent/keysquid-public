/** Framework-agnostic HTTP response shape used by the EST / SCEP / ACME handlers. */
export interface HttpResponse<B = string | Uint8Array | Record<string, unknown>> {
  status: number;
  headers: Record<string, string>;
  body: B;
}

export function textResponse(status: number, body: string): HttpResponse<string> {
  return { status, headers: { "Content-Type": "text/plain; charset=utf-8" }, body };
}

/** Decode a base64 (possibly line-wrapped) body; raw DER (starting 0x30) is accepted as-is. */
export function decodeBase64Body(body: string | Uint8Array): Uint8Array {
  if (typeof body !== "string") {
    if (body[0] === 0x30) return body;
    body = Buffer.from(body).toString("latin1");
  }
  const clean = body.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length === 0) throw new Error("body is not valid base64");
  return new Uint8Array(Buffer.from(clean, "base64"));
}

export function base64Wrapped(b: Uint8Array): string {
  return `${(Buffer.from(b).toString("base64").match(/.{1,76}/g) ?? []).join("\r\n")}\r\n`;
}
