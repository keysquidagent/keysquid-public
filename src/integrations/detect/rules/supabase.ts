import type { DetectRule } from "../types";

export const supabase: DetectRule = {
  id: "supabase",
  providerId: "supabase",
  service: { name: "Supabase", color: "#3ECF8E" },
  values: [/\b(sb_secret_[A-Za-z0-9_-]{20,})\b/],
  names: [/^SUPABASE_(SECRET_KEY|SERVICE_ROLE_KEY)$/],
  companions: [{ name: /^(NEXT_PUBLIC_)?SUPABASE_URL$/, field: "projectRef" }],
  connect: { url: "https://supabase.com/dashboard/account/tokens", label: "Create an access token", field: "token", scopes: "A personal access token (sbp_…). Keysquid uses it to create and delete secret keys for this project." },
  scan: { id: "supabase", name: "Supabase secret key" },
};
