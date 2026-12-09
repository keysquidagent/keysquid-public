import { describe, expect, it } from "vitest";
import { itemMatch, matchKind, pageOf, savedOf } from "../extension/chrome/src/match";

const p = (u: string) => pageOf(u)!;

describe("which logins fill on which page", () => {
  it("same site and its subdomains", () => {
    expect(matchKind("github.com", p("https://github.com/login"))).toBe("exact");
    expect(matchKind("https://www.github.com", p("https://github.com/"))).toBe("exact");
    expect(matchKind("github.com", p("https://gist.github.com/"))).toBe("sub");
    expect(matchKind("accounts.google.com", p("https://accounts.google.com/signin"))).toBe("exact");
  });
  it("never on look-alikes", () => {
    for (const u of ["https://github.com.evil.io/", "https://evil-github.com/", "https://githubcom.io/", "https://github.co/", "https://gíthub.com/"]) expect(matchKind("github.com", p(u))).toBeNull();
    expect(matchKind("accounts.google.com", p("https://google.com/"))).toBeNull();
    expect(matchKind("mybank.co.uk", p("https://evilbank.co.uk/"))).toBeNull();
  });
  it("shared hosting and public suffixes don't match every site under them", () => {
    expect(matchKind("co.uk", p("https://mybank.co.uk/"))).toBeNull();
    expect(matchKind("github.io", p("https://attacker.github.io/"))).toBeNull();
    expect(matchKind("alice.github.io", p("https://alice.github.io/"))).toBe("exact");
    expect(matchKind("alice.github.io", p("https://bob.github.io/"))).toBeNull();
  });
  it("https logins never fill on http pages; ports must match", () => {
    expect(matchKind("https://example.com", p("http://example.com/"))).toBeNull();
    expect(matchKind("example.com", p("http://example.com/"))).toBeNull();
    expect(matchKind("http://example.com", p("http://example.com/"))).toBe("exact");
    expect(matchKind("localhost:3000", p("http://localhost:3000/"))).toBe("exact");
    expect(matchKind("localhost:3000", p("http://localhost:4000/"))).toBeNull();
    expect(matchKind("192.168.1.1", p("http://192.168.1.1/"))).toBe("exact");
    expect(matchKind("168.1.1", p("http://192.168.1.1/"))).toBeNull();
  });
  it("only web pages, never other schemes or junk", () => {
    expect(pageOf("chrome://settings")).toBeNull();
    expect(pageOf("file:///etc/passwd")).toBeNull();
    expect(pageOf("javascript:alert(1)")).toBeNull();
    expect(pageOf("https://user:pw@example.com/")).toBeNull();
    expect(savedOf("javascript:alert(1)")).toBeNull();
    expect(savedOf("")).toBeNull();
  });
  it("an item's best URL wins", () => {
    expect(itemMatch(["example.org", "gist.github.com", "github.com"], p("https://github.com/"))).toBe("exact");
    expect(itemMatch(["github.com"], p("https://api.github.com/"))).toBe("sub");
    expect(itemMatch([], p("https://github.com/"))).toBeNull();
  });
});

describe("embedded frames", () => {
  const P = (u: string) => pageOf(u);
  it("same site over https only", async () => {
    const { sameSite, siteOf } = await import("../extension/chrome/src/match");
    expect(siteOf("accounts.google.com")).toBe("google.com");
    expect(siteOf("shop.example.co.uk")).toBe("example.co.uk");
    expect(sameSite(P("https://www.example.com/"), P("https://accounts.example.com/login"))).toBe(true);
    expect(sameSite(P("https://evil.com/"), P("https://accounts.example.com/login"))).toBe(false);
    expect(sameSite(P("https://a.co.uk/"), P("https://b.co.uk/"))).toBe(false);
    expect(sameSite(P("http://www.example.com/"), P("https://accounts.example.com/"))).toBe(false);
    expect(sameSite(P("https://www.example.com/"), P("http://accounts.example.com/"))).toBe(false);
    expect(sameSite(P("https://example.com.evil.io/"), P("https://example.com/"))).toBe(false);
  });
});
