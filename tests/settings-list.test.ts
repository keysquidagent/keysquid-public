import { describe, expect, it } from "vitest";
import { classifyVar } from "@/integrations/detect/settings";

describe("lists of links are settings, not secrets", () => {
  it("SAME_AS as a JSON array of profile URLs", () => {
    expect(classifyVar("SAME_AS", '["https://x.com/acme","https://www.linkedin.com/company/acme","https://github.com/acme"]')).toBe("setting");
  });
  it("comma separated URLs", () => {
    expect(classifyVar("SOCIAL_LINKS", "https://x.com/acme, https://instagram.com/acme")).toBe("setting");
  });
  it("still catches a credential in a list or a URL with a token", () => {
    expect(classifyVar("UPSTREAMS", '["https://user:p4ssw0rdXyz@db.example.com","https://example.com"]')).toBe("secret");
    expect(classifyVar("HOOKS", '["https://example.com/hook?token=abc123def456","https://example.com"]')).toBe("secret");
    expect(classifyVar("SOMETHING", '["Zx81kQp0LmN2vB7tR4yW9sD3fG6hJ1kL","x"]')).toBe("secret");
  });
});
