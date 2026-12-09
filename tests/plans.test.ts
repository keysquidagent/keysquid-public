import { describe, expect, it } from "vitest";
import { PLANS, PAID_PLANS, cents, effectivePlan, hasFeature, priceFor, planById } from "@/lib/plans";

describe("pricing", () => {
  it("has three flat plans: 9.99, 19.99 and 99.99 a month", () => {
    expect(PAID_PLANS.map((p) => [p.name, p.monthly])).toEqual([["Starter", 9.99], ["Pro", 19.99], ["Unlimited", 99.99]]);
  });
  it("limits projects and secrets per plan", () => {
    expect(planById("starter").limits).toMatchObject({ projects: 1, secrets: 10 });
    expect(planById("pro").limits).toMatchObject({ projects: 5, secrets: 50 });
    expect(planById("team").limits.projects).toBe(Infinity);
    expect(planById("team").limits.secrets).toBe(Infinity);
  });
  it("prices are flat per workspace, yearly is two months free", () => {
    expect(priceFor(planById("pro"), "monthly", 40)).toBe(19.99);
    expect(priceFor(planById("starter"), "yearly")).toBe(99.9);
    expect(priceFor(planById("team"), "yearly")).toBe(999.9);
    expect(priceFor(planById("enterprise"), "monthly")).toBeNull();
    expect(cents(9.99)).toBe(999);
    expect(cents(99.99)).toBe(9999);
  });
  it("has no free tier: no plan means nothing new can be added", () => {
    const none = planById("free");
    expect(none.listed).toBe(false);
    expect(none.limits.projects).toBe(0);
    expect(none.limits.secrets).toBe(0);
    const lapsed = { plan: "pro", subscriptionStatus: "canceled", billingSource: "stripe", currentPeriodEnd: null };
    expect(effectivePlan(lapsed).id).toBe("free");
  });
  it("tiers business features, never security", () => {
    expect(hasFeature(planById("starter"), "dynamicSecrets")).toBe(false);
    expect(hasFeature(planById("pro"), "dynamicSecrets")).toBe(true);
    expect(hasFeature(planById("pro"), "scim")).toBe(false);
    expect(hasFeature(planById("team"), "scim")).toBe(true);
    for (const p of PLANS.filter((x) => x.listed)) expect(p.limits.emergency).toBe(true);
  });
});
