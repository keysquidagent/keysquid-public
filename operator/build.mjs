// Bundles the operator (and the @keysquid/sdk sources it imports) into one ESM file with no runtime dependencies.
import { build } from "esbuild";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
await build({
  entryPoints: [join(here, "src/main.ts")],
  outfile: join(here, "dist/keysquid-operator.mjs"),
  bundle: true,
  platform: "node",
  target: "node22",
  format: "esm",
  legalComments: "none",
  minifySyntax: true,
  logLevel: "info",
});
