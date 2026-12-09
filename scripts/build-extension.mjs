// Build Keysquid for Chrome (extension/chrome/dist) or Keysquid for Firefox (extension/chrome/dist-firefox), plus a zip.
//   node scripts/build-extension.mjs                 Chrome, talks to https://keysquid.com
//   node scripts/build-extension.mjs --store         Chrome Web Store upload (no "key")
//   node scripts/build-extension.mjs --firefox       Firefox (addons.mozilla.org upload)
//   node scripts/build-extension.mjs --api=http://localhost:3000
// Everything is bundled: the extension loads no remote code. Both browsers share the same source; the few
// differences are behind __FIREFOX__ (side panel vs sidebar, offscreen clipboard, Chrome's icon store).
import { build } from "esbuild";
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { join } from "node:path";

const firefox = process.argv.includes("--firefox");
const root = new URL("../extension/chrome/", import.meta.url).pathname;
const dist = join(root, firefox ? "dist-firefox" : "dist");
const api = (process.argv.find((a) => a.startsWith("--api=")) ?? "--api=https://keysquid.com").slice(6).replace(/\/+$/, "");
const logo = readFileSync(new URL("../src/components/Logo.tsx", import.meta.url), "utf8");
const markPath = /KEYSQUID_MARK_PATH =\s*"([^"]+)"/.exec(logo)?.[1];
if (!markPath) throw new Error("logo path not found");

rmSync(dist, { recursive: true, force: true });
mkdirSync(dist, { recursive: true });
const common = {
  bundle: true,
  minify: true,
  sourcemap: false,
  target: firefox ? "firefox142" : "chrome127",
  define: { __API__: JSON.stringify(api), __MARK_PATH__: JSON.stringify(markPath), __FIREFOX__: JSON.stringify(firefox) },
  legalComments: "none",
  logLevel: "warning",
};
// Firefox runs the background as a plain script (an event page), not an ES module service worker.
await build({ ...common, entryPoints: [join(root, "src/background.ts")], outfile: join(dist, "background.js"), format: firefox ? "iife" : "esm" });
await build({ ...common, entryPoints: [join(root, "src/popup.ts")], outfile: join(dist, "popup.js"), format: "esm" });
if (!firefox) await build({ ...common, entryPoints: [join(root, "src/offscreen.ts")], outfile: join(dist, "offscreen.js"), format: "esm" });
await build({ ...common, entryPoints: [join(root, "src/content.ts")], outfile: join(dist, "content.js"), format: "iife" });
await build({ ...common, entryPoints: [join(root, "src/passkey-page.ts")], outfile: join(dist, "passkey-page.js"), format: "iife" });

const manifest = JSON.parse(readFileSync(join(root, "manifest.json"), "utf8"));
if (api !== "https://keysquid.com") manifest.name = `Keysquid (${new URL(api).host})`;
// The Web Store sets the id itself and rejects a "key"; --store drops it.
if (process.argv.includes("--store")) delete manifest.key;
if (firefox) {
  delete manifest.key;
  delete manifest.minimum_chrome_version;
  delete manifest.side_panel;
  manifest.background = { scripts: ["background.js"] };
  // No offscreen documents (the background page writes to the clipboard itself), no Chrome icon store, no side panel.
  manifest.permissions = manifest.permissions.filter((p) => !["offscreen", "favicon", "sidePanel"].includes(p));
  manifest.sidebar_action = { default_panel: "popup.html", default_title: "Keysquid", default_icon: manifest.action.default_icon, open_at_install: false };
  // Ctrl+Shift+K is Firefox's web console, so the sidebar opens with Alt+Shift+K.
  manifest.commands = {
    _execute_sidebar_action: { suggested_key: { default: "Alt+Shift+K" }, description: "Open Keysquid" },
    "fill-login": manifest.commands["fill-login"],
  };
  manifest.browser_specific_settings = {
    gecko: {
      id: "keysquid@keysquid.com",
      strict_min_version: "142.0",
      data_collection_permissions: { required: ["authenticationInfo", "personallyIdentifyingInfo", "financialAndPaymentInfo"] },
    },
  };
}
writeFileSync(join(dist, "manifest.json"), JSON.stringify(manifest, null, 2));
for (const f of ["popup.html", "popup.css", ...(firefox ? [] : ["offscreen.html"]), "icons"]) cpSync(join(root, f), join(dist, f), { recursive: true });
// The popup's own typeface, packed inside the extension (nothing loads from the web).
mkdirSync(join(dist, "fonts"), { recursive: true });
for (const [dir, file] of [["geist-sans", "Geist-Variable.woff2"], ["geist-mono", "GeistMono-Variable.woff2"]]) cpSync(new URL(`../node_modules/geist/dist/fonts/${dir}/${file}`, import.meta.url).pathname, join(dist, "fonts", file));
const zip = join(root, `keysquid-${firefox ? "firefox" : "chrome"}-${manifest.version}${process.argv.includes("--store") ? "-store" : ""}.zip`);
rmSync(zip, { force: true });
execFileSync("zip", ["-qr", zip, "."], { cwd: dist });
console.log(`built ${dist} (${api}) and ${zip}`);
