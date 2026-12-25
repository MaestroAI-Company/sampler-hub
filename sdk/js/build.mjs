import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../..");
const dist = path.join(here, "dist");
const wasm = path.join(
  root,
  "target/wasm32-unknown-unknown/release/sampler_hub_client.wasm",
);

fs.mkdirSync(dist, { recursive: true });

try {
  execFileSync("wasm-bindgen", ["--version"], { stdio: "ignore" });
} catch {
  console.error("wasm-bindgen CLI missing: cargo install wasm-bindgen-cli");
  process.exit(1);
}

execFileSync(
  "cargo",
  [
    "build",
    "--release",
    "--target",
    "wasm32-unknown-unknown",
    "-p",
    "sampler-hub-client",
  ],
  { cwd: root, stdio: "inherit" },
);

execFileSync(
  "wasm-bindgen",
  ["--target", "web", "--out-dir", dist, wasm],
  { cwd: root, stdio: "inherit" },
);
