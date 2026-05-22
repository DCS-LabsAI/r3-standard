// SPDX-License-Identifier: MIT
//
// R+3 reference — Audit Bundle Builder
//
// Takes a set of R+2 receipts for a period and produces a signed,
// Merkle-rooted R+3 audit bundle.
//
// Spec: https://dcslabs.ai/standard/r3  §4 Bundle Format · §6 Signature Scheme
//
// Usage:
//   r3-build ./receipts-2026-05/ --period 2026-05 --out bundle.json
//
//   The receipts directory contains one JSON file per R+2 receipt.
//   --prev points to the previous period's bundle (for sequence linkage).

import { readFile, writeFile, readdir } from "fs/promises";
import { join } from "path";
import { sha256 } from "@noble/hashes/sha256";
import * as ed from "@noble/ed25519";
import { canonicalize } from "json-canonicalize";
import { buildTree } from "../lib/merkle";

// ── Types ────────────────────────────────────────────────────────────

interface R2Receipt {
  receipt_id: string;
  agent_id: string;
  action: string;
  ts: string;            // RFC 3339
  payload_hash: string;
  signature: string;     // ed25519 over the receipt
  [k: string]: unknown;
}

interface R3BundleHeader {
  r3_version: "0.1.0";
  bundle_id: string;
  issuer_id: string;             // operator DID
  period_start: string;          // RFC 3339
  period_end: string;
  sequence: number;              // monotonic, +1 per bundle
  prev_bundle_hash: string;      // SHA-256 of the previous bundle, or genesis zero
  receipt_count: number;
  merkle_root: string;           // 0x-hex
  built_at: string;              // RFC 3339
}

interface R3Bundle {
  header: R3BundleHeader;
  signature: string;             // ed25519 over canonical(header)
  signer_pubkey: string;         // 0x-hex ed25519 public key
  anchor?: {                     // filled by anchor.ts if used
    chain: string;
    tx_hash: string;
    block_number: number;
  };
}

const GENESIS_PREV = "0x" + "0".repeat(64);

// ── Helpers ──────────────────────────────────────────────────────────

function toHex(b: Uint8Array): string {
  return "0x" + Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
}

/** SHA-256 of a bundle object (canonical JSON) — used as prev_bundle_hash. */
export function bundleHash(bundle: R3Bundle): string {
  return toHex(sha256(new TextEncoder().encode(canonicalize(bundle))));
}

/**
 * Deterministic receipt ordering: ascending by timestamp, then by
 * receipt_id as tiebreak. The Merkle root is order-dependent, so the
 * builder and every verifier MUST sort identically.
 */
function sortReceipts(receipts: R2Receipt[]): R2Receipt[] {
  return [...receipts].sort((a, b) => {
    if (a.ts !== b.ts) return a.ts < b.ts ? -1 : 1;
    return a.receipt_id < b.receipt_id ? -1 : 1;
  });
}

// ── Core build ───────────────────────────────────────────────────────

export async function buildBundle(opts: {
  receipts: R2Receipt[];
  issuerId: string;
  periodStart: string;
  periodEnd: string;
  sequence: number;
  prevBundleHash: string;
  signingKey: Uint8Array;        // 32-byte ed25519 private key
}): Promise<R3Bundle> {
  if (opts.receipts.length === 0) {
    throw new Error("R+3: refusing to build an empty bundle");
  }

  const ordered = sortReceipts(opts.receipts);
  const tree = buildTree(ordered);

  const header: R3BundleHeader = {
    r3_version: "0.1.0",
    bundle_id: `r3_${opts.periodStart.slice(0, 7)}_${opts.sequence}`,
    issuer_id: opts.issuerId,
    period_start: opts.periodStart,
    period_end: opts.periodEnd,
    sequence: opts.sequence,
    prev_bundle_hash: opts.prevBundleHash,
    receipt_count: ordered.length,
    merkle_root: tree.root,
    built_at: new Date().toISOString(),
  };

  // Sign the canonical header — NOT the receipts. The Merkle root commits
  // to the receipts; the signature commits to the header (which commits
  // to the root). One signature secures the whole period.
  const headerBytes = new TextEncoder().encode(canonicalize(header));
  const signature = await ed.signAsync(headerBytes, opts.signingKey);
  const pubkey = await ed.getPublicKeyAsync(opts.signingKey);

  return {
    header,
    signature: toHex(signature),
    signer_pubkey: toHex(pubkey),
  };
}

// ── CLI ──────────────────────────────────────────────────────────────

if (require.main === module) {
  (async () => {
    const args = process.argv.slice(2);
    const get = (k: string) => args[args.indexOf(`--${k}`) + 1];
    const receiptsDir = args[0];
    const period = get("period");                 // e.g. "2026-05"
    const outPath = get("out") ?? "bundle.json";
    const prevPath = get("prev");                  // optional

    if (!receiptsDir || !period) {
      console.error("Usage: r3-build <receipts-dir> --period YYYY-MM [--prev prev.json] [--out bundle.json]");
      process.exit(1);
    }

    // Load every receipt JSON in the directory
    const files = (await readdir(receiptsDir)).filter((f) => f.endsWith(".json"));
    const receipts: R2Receipt[] = [];
    for (const f of files) {
      receipts.push(JSON.parse(await readFile(join(receiptsDir, f), "utf-8")));
    }

    // Sequence + prev linkage
    let sequence = 1;
    let prevHash = GENESIS_PREV;
    if (prevPath) {
      const prev: R3Bundle = JSON.parse(await readFile(prevPath, "utf-8"));
      sequence = prev.header.sequence + 1;
      prevHash = bundleHash(prev);
    }

    // Signing key from env (hex). In production this comes from a KMS.
    const keyHex = process.env.R3_SIGNING_KEY;
    if (!keyHex) {
      console.error("R+3: set R3_SIGNING_KEY (32-byte hex ed25519 private key)");
      process.exit(1);
    }
    const signingKey = Uint8Array.from(
      (keyHex.replace(/^0x/, "").match(/.{2}/g) || []).map((h) => parseInt(h, 16))
    );

    const [y, m] = period.split("-").map(Number);
    const periodStart = new Date(Date.UTC(y, m - 1, 1)).toISOString();
    const periodEnd = new Date(Date.UTC(y, m, 0, 23, 59, 59)).toISOString();

    const bundle = await buildBundle({
      receipts,
      issuerId: process.env.R3_ISSUER_ID ?? "did:dcs:operator",
      periodStart,
      periodEnd,
      sequence,
      prevBundleHash: prevHash,
      signingKey,
    });

    await writeFile(outPath, canonicalize(bundle));
    console.log(`✓ R+3 bundle written to ${outPath}`);
    console.log(`  period:        ${period}`);
    console.log(`  receipts:      ${bundle.header.receipt_count}`);
    console.log(`  merkle root:   ${bundle.header.merkle_root}`);
    console.log(`  sequence:      #${bundle.header.sequence}`);
    console.log(`  next step:     r3-verify ${outPath}  (then optionally anchor it)`);
  })().catch((e) => {
    console.error("R+3 build failed:", e);
    process.exit(1);
  });
}
