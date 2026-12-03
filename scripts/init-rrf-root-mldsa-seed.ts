#!/usr/bin/env tsx
/**
 * One-time: mint the ML-DSA-65 half of the RRF root signing identity
 * (pqc-hybrid-v1). Run locally by the operator; never in CI.
 *
 * Writes the 32-byte FIPS 204 seed (base64) to --out (mode 0600, refuses to
 * overwrite) and prints the public key and pq_kid to stdout. The seed is the
 * only secret; the public key is derived from it at runtime.
 *
 *   npx tsx scripts/init-rrf-root-mldsa-seed.ts --out ./rrf-root-mldsa-seed.b64
 *   npx wrangler pages secret put RRF_ROOT_MLDSA_SEED \
 *     --project-name robot-registry-foundation < ./rrf-root-mldsa-seed.b64
 *   # archive the seed in 1Password, then delete the local file
 *
 * NOT IDEMPOTENT: every run mints a fresh key. Replacing the secret later
 * changes pq_kid, and every hybrid root signature made under the old key then
 * needs the old public key to verify. Rotate deliberately, not by re-running.
 */

import { writeFileSync, existsSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { parseArgs } from "node:util";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const { values } = parseArgs({ options: { out: { type: "string" } } });
const out = values.out;
if (!out) {
  console.error("error: --out <path> is required (the seed is written there, mode 0600)");
  process.exit(2);
}
if (existsSync(out)) {
  console.error(`error: ${out} exists; refusing to overwrite a seed`);
  process.exit(2);
}

const seed = new Uint8Array(randomBytes(32));
const { publicKey } = ml_dsa65.keygen(seed);
const pqKid = createHash("sha256").update(publicKey).digest("hex").slice(0, 8);

writeFileSync(out, Buffer.from(seed).toString("base64"), { mode: 0o600 });

process.stdout.write(JSON.stringify({
  kid: "rrf-root",
  alg: "ML-DSA-65",
  pq_kid: pqKid,
  public_key_b64: Buffer.from(publicKey).toString("base64"),
}, null, 2) + "\n");
process.stderr.write(`seed written to ${out} (mode 0600). Archive it in 1Password, then delete the file.\n`);
