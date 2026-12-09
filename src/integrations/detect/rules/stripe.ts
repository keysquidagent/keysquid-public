import type { DetectRule } from "../types";

export const stripe: DetectRule = {
  id: "stripe",
  providerId: "stripe",
  service: { name: "Stripe", color: "#635BFF" },
  values: [/\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,99})\b/],
  names: [/^STRIPE_(SECRET|API|RESTRICTED)_KEY$/],
  connect: { url: "https://dashboard.stripe.com/apikeys", label: "Open Stripe API keys", field: "" },
  scan: { id: "stripe", name: "Stripe secret key" },
};
