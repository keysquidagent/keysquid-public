// Builds dist/index.mjs (ESM), dist/index.cjs (CJS) and .d.ts files.
// Uses the monorepo's esbuild and TypeScript; the published package has zero runtime dependencies.
import { build } from "esbuild";
import { execFileSync } from "node:child_process";
import { rmSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
rmSync(join(here, "dist"), { recursive: true, force: true });
const common = { entryPoints: [join(here, "src/index.ts")], bundle: true, platform: "node", target: "node18", legalComments: "none", logLevel: "info" };
await build({ ...common, format: "esm", outfile: join(here, "dist/index.mjs") });
await build({ ...common, format: "cjs", outfile: join(here, "dist/index.cjs") });
const tsc = createRequire(import.meta.url).resolve("typescript/bin/tsc");
execFileSync(process.execPath, [tsc, "-p", join(here, "tsconfig.json")], { stdio: "inherit" });
