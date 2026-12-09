import { describe, expect, it } from "vitest";
import { signV4, signedGetCallerIdentity } from "../src/sigv4.js";

const credentials = { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" };
const date = new Date("2015-08-30T12:36:00Z");

describe("signV4", () => {
  it("matches the AWS documentation example (IAM ListUsers)", () => {
    const h = signV4({
      method: "GET",
      url: "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
      headers: { "Content-Type": "application/x-www-form-urlencoded; charset=utf-8" },
      body: "",
      region: "us-east-1",
      service: "iam",
      credentials,
      date,
    });
    expect(h.Authorization).toBe(
      "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7",
    );
    expect(h["X-Amz-Date"]).toBe("20150830T123600Z");
  });

  it("matches @smithy/signature-v4 for a POST with session token and odd query characters", () => {
    // Expected value produced by AWS's own signer (applyChecksum: false) for the same input.
    const h = signV4({
      method: "POST",
      url: "https://sts.us-west-2.amazonaws.com/?x*=1&a=b%20c",
      headers: { "Content-Type": "application/x-www-form-urlencoded; charset=utf-8" },
      body: "Action=GetCallerIdentity&Version=2011-06-15",
      region: "us-west-2",
      service: "sts",
      credentials: { ...credentials, sessionToken: "SESSIONTOKEN" },
      date,
    });
    expect(h.Authorization).toContain("SignedHeaders=content-type;host;x-amz-date;x-amz-security-token");
    expect(h.Authorization).toContain("Signature=d6a424fe4038e8e04d670472c0fa9167ecd0bec07cf9083b68876028067a0e3a");
    expect(h["X-Amz-Security-Token"]).toBe("SESSIONTOKEN");
  });
});

describe("signedGetCallerIdentity", () => {
  it("builds the payload the agent's aws verifier expects", () => {
    const p = signedGetCallerIdentity({ ...credentials, sessionToken: "tok" }, "eu-west-1", date);
    expect(p.iamHttpRequestMethod).toBe("POST");
    expect(Buffer.from(p.iamRequestBody, "base64").toString()).toBe("Action=GetCallerIdentity&Version=2011-06-15");
    expect(Buffer.from(p.iamRequestUrl, "base64").toString()).toBe("https://sts.eu-west-1.amazonaws.com/");
    const headers = JSON.parse(Buffer.from(p.iamRequestHeaders, "base64").toString()) as Record<string, string>;
    expect(headers.Host).toBe("sts.eu-west-1.amazonaws.com");
    expect(headers["X-Amz-Security-Token"]).toBe("tok");
    expect(headers.Authorization).toMatch(/^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE\/20150830\/eu-west-1\/sts\/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token, Signature=[0-9a-f]{64}$/);
  });
});
