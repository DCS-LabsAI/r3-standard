// SPDX-License-Identifier: MIT
//
// R+3 reference — Audit Bundle Verifier
//
// Verifies an R+3 bundle end-to-end. A regulator, auditor, or counterparty
// runs this; it requires no trust in the operator.
//
// Spec: https://dcslabs.ai/standard/r3  §8 Verification Procedure
//
// Checks, in order:
//   1. Schema + version
//   2. Merkle root recomputes from the receipts (tamper detection)
//   3. Operator ed25519 signature over the header is valid
//   4. Sequence number is monotonic and prev_bundle_hash links correctly
//   5. (optional) the on-chain anchor resolves to this Merkle root
//
// Usage:
//   r3-verify bundle.json [--receipts ./receipts-2026-05/] [--prev prev.json]
//
//   --receipts lets the verifier independently recompute the Merkle root.
//   Without it, only the signature + structure are checked (the root is
//   trusted as stated). With it, tampering is fully detectable.

import { readFile, readdir } from "fs/promises";
import { join } from "path";
import { sha256 } from "@noble/hashes/sha256";
import * as ed from "@noble/ed25519";
import { canonicalize } from "json-canonicalize";
import { recomputeRoot } from "../lib/merkle";

interface VerifyResult {
  ok: boolean;
  checks: { name: string; ok: boolean; detail: string }[];
}

function fromHex(h: string): Uint8Array {
  const s = h.replace(/^0x/, "");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
}
function toHex(b: Uint8Array): string {
  return "0x" + Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
}

function sortReceipts(receipts: any[]): any[] {
  return [...receipts].sort((a, b) => {
    if (a.ts !== b.ts) return a.ts < b.ts ? -1 : 1;
    return a.receipt_id < b.receipt_id ? -1 : 1;
  });
}

const GENESIS_PREV = "0x" + "0".repeat(64);

export async function verifyBundle(
  bundle: any,
  opts: {
    receipts?: any[];
    prevBundle?: any;
    /** Trusted/anchored predecessor hash, used when the full predecessor
     *  bundle is unavailable but its hash is known from a trusted source. */
    prevBundleHash?: string;
    /** Audit-grade mode. When true, a non-genesis bundle MUST be supplied a
     *  predecessor (full bundle or trusted prevBundleHash) and the
     *  prev_bundle_hash MUST chain correctly, else verification fails. This
     *  closes the history-fork / rollback gap. */
    requirePredecessor?: boolean;
  } = {}
): Promise<VerifyResult> {
  const checks: VerifyResult["checks"] = [];
  const add = (name: string, ok: boolean, detail: string) =>
    checks.push({ name, ok, detail });

  // 1. Schema + version
  const hasShape =
    bundle?.header && bundle?.signature && bundle?.signer_pubkey;
  add("schema", !!hasShape, hasShape ? "header + signature + pubkey present" : "malformed bundle");
  if (!hasShape) return { ok: false, checks };

  const versionOk = bundle.header.r3_version === "0.1.0";
  add("version", versionOk, `r3_version = ${bundle.header.r3_version}`);

  // 2. Merkle root recomputes (only if receipts supplied)
  if (opts.receipts && opts.receipts.length > 0) {
    const ordered = sortReceipts(opts.receipts);
    const recomputed = recomputeRoot(ordered);
    const rootOk =
      recomputed.toLowerCase() === bundle.header.merkle_root.toLowerCase() &&
      ordered.length === bundle.header.receipt_count;
    add(
      "merkle root",
      rootOk,
      rootOk
        ? `recomputed from ${ordered.length} receipts · match`
        : `MISMATCH — stated ${bundle.header.merkle_root}, recomputed ${recomputed} (${ordered.length} vs ${bundle.header.receipt_count} receipts) — bundle has been tampered with`
    );
  } else {
    add("merkle root", true, "receipts not supplied — root trusted as stated (pass --receipts to fully verify)");
  }

  // 3. Operator signature over the canonical header
  let sigOk = false;
  try {
    const headerBytes = new TextEncoder().encode(canonicalize(bundle.header));
    sigOk = await ed.verifyAsync(
      fromHex(bundle.signature),
      headerBytes,
      fromHex(bundle.signer_pubkey)
    );
  } catch {
    sigOk = false;
  }
  add("operator signature", sigOk, sigOk ? "ed25519 over header · valid" : "INVALID — header was altered or wrong key");

  // 4. Sequence + prev-hash linkage
  const isGenesis =
    bundle.header.sequence === 1 &&
    bundle.header.prev_bundle_hash === GENESIS_PREV;

  if (opts.prevBundle) {
    // Full predecessor supplied — verify sequence AND prev-hash linkage.
    const seqOk = bundle.header.sequence === opts.prevBundle.header.sequence + 1;
    const prevHash = toHex(
      sha256(new TextEncoder().encode(canonicalize(opts.prevBundle)))
    );
    const linkOk = bundle.header.prev_bundle_hash.toLowerCase() === prevHash.toLowerCase();
    add(
      "sequence",
      seqOk && linkOk,
      seqOk && linkOk
        ? `monotonic · #${bundle.header.sequence} links to #${opts.prevBundle.header.sequence}`
        : `BROKEN CHAIN — seq ${bundle.header.sequence} / prev #${opts.prevBundle.header.sequence}, prev-hash ${linkOk ? "ok" : "mismatch"}`
    );
  } else if (opts.prevBundleHash) {
    // Only a trusted/anchored predecessor hash supplied — verify linkage.
    const linkOk =
      bundle.header.prev_bundle_hash.toLowerCase() ===
      opts.prevBundleHash.toLowerCase();
    add(
      "sequence",
      linkOk,
      linkOk
        ? `prev-hash links to trusted/anchored predecessor #${bundle.header.sequence - 1}`
        : `BROKEN CHAIN — prev_bundle_hash does not match the trusted/anchored predecessor hash (history fork / rollback)`
    );
  } else if (opts.requirePredecessor) {
    // Strict / audit-grade mode with NO predecessor supplied.
    if (isGenesis) {
      add("sequence", true, "genesis bundle (#1) — all-zero predecessor accepted in strict mode");
    } else {
      add(
        "sequence",
        false,
        `STRICT MODE — predecessor required but not supplied for non-genesis bundle #${bundle.header.sequence}; ` +
          `cannot rule out a history fork / rollback. Pass --prev or a trusted prevBundleHash.`
      );
    }
  } else {
    // Lenient default — unchanged behaviour.
    add(
      "sequence",
      true,
      isGenesis ? "genesis bundle (#1, no predecessor)" : "prev bundle not supplied — chain link unchecked"
    );
  }

  // 5. On-chain anchor (optional). When BASE_RPC_URL is set, the anchor tx
  //    is resolved on-chain and its calldata confirmed to commit this root.
  if (bundle.anchor) {
    if (process.env.BASE_RPC_URL) {
      let anchorOk = false;
      try {
        const { verifyAnchor } = await import("../anchor/anchor");
        anchorOk = await verifyAnchor(bundle);
      } catch (e: any) {
        add("on-chain anchor", false, `anchor resolve error — ${e?.message || e}`);
      }
      if (checks[checks.length - 1]?.name !== "on-chain anchor") {
        add(
          "on-chain anchor",
          anchorOk,
          anchorOk
            ? `resolved on ${bundle.anchor.chain} — tx ${bundle.anchor.tx_hash} commits this Merkle root`
            : `MISMATCH — ${bundle.anchor.chain} tx ${bundle.anchor.tx_hash} does not commit this bundle's Merkle root`
        );
      }
    } else {
      add("on-chain anchor", true, `anchor present — chain ${bundle.anchor.chain}, tx ${bundle.anchor.tx_hash} (set BASE_RPC_URL to resolve on-chain)`);
    }
  } else {
    add("on-chain anchor", true, "no anchor — bundle is signed but not chain-anchored (optional)");
  }

  const ok = checks.every((c) => c.ok);
  return { ok, checks };
}

/**
 * Audit-grade verification. Identical to verifyBundle but with
 * requirePredecessor forced on: a non-genesis bundle MUST be accompanied by
 * its predecessor (full bundle or trusted prevBundleHash) and chain
 * correctly, otherwise verification fails. Use this for regulator / auditor
 * verification where history-fork and rollback attacks must be detected.
 */
export async function verifyBundleStrict(
  bundle: any,
  opts: { receipts?: any[]; prevBundle?: any; prevBundleHash?: string } = {}
): Promise<VerifyResult> {
  return verifyBundle(bundle, { ...opts, requirePredecessor: true });
}

// ── CLI ──────────────────────────────────────────────────────────────

if (require.main === module) {
  (async () => {
    const args = process.argv.slice(2);
    // Return the value after --<k>, or undefined when the flag is absent.
    // (indexOf → -1, and args[-1+1] = args[0] would wrongly grab the bundle path.)
    const get = (k: string) => {
      const i = args.indexOf(`--${k}`);
      return i >= 0 ? args[i + 1] : undefined;
    };
    const bundlePath = args[0];
    const receiptsDir = get("receipts");
    const prevPath = get("prev");
    const prevHash = get("prev-hash");
    const strict = args.includes("--strict");

    if (!bundlePath) {
      console.error("Usage: r3-verify <bundle.json> [--receipts <dir>] [--prev <prev.json>] [--prev-hash <0xhex>] [--strict]");
      process.exit(1);
    }

    const bundle = JSON.parse(await readFile(bundlePath, "utf-8"));

    let receipts: any[] | undefined;
    if (receiptsDir) {
      const files = (await readdir(receiptsDir)).filter((f) => f.endsWith(".json"));
      receipts = [];
      for (const f of files) {
        receipts.push(JSON.parse(await readFile(join(receiptsDir, f), "utf-8")));
      }
    }

    const prevBundle = prevPath
      ? JSON.parse(await readFile(prevPath, "utf-8"))
      : undefined;

    const result = await verifyBundle(bundle, {
      receipts,
      prevBundle,
      prevBundleHash: prevHash,
      requirePredecessor: strict,
    });

    for (const c of result.checks) {
      const mark = c.ok ? "[ ok ]" : "[fail]";
      console.log(`${mark}   ${c.name.padEnd(20)} ${c.detail}`);
    }
    console.log("");
    if (result.ok) {
      console.log(`R+3 bundle VERIFIED — ${bundle.header.bundle_id}, ${bundle.header.receipt_count} receipts, period ${bundle.header.period_start.slice(0,10)} → ${bundle.header.period_end.slice(0,10)}.`);
      process.exit(0);
    } else {
      console.log("R+3 bundle FAILED verification — see [fail] rows above.");
      process.exit(2);
    }
  })().catch((e) => {
    console.error("R+3 verify error:", e);
    process.exit(1);
  });
}
