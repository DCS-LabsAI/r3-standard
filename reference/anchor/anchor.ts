// SPDX-License-Identifier: MIT
//
// R+3 reference — On-Chain Anchor
//
// Writes an R+3 bundle's Merkle root to Base in one transaction. After
// anchoring, the bundle is independently verifiable forever — even if the
// operator disappears, the root is on an immutable public ledger.
//
// Spec: https://dcslabs.ai/standard/r3  §7 On-Chain Anchor
//
// The anchor is OPTIONAL. A signed bundle is already tamper-evident; the
// anchor adds censorship-resistance and a public timestamp. Cost: a few
// cents of gas on Base for a single calldata transaction.
//
// Anchor encoding (the simplest conforming form — needs no deployed
// contract): a 0-value self-transaction whose calldata is
//     "R3" (0x5233)  ||  version (0x01)  ||  merkle_root (32 bytes)
// Anyone can later read that tx's calldata and confirm the root.
//
// Usage:
//   r3-anchor bundle.json --out bundle-anchored.json
//
// Env:
//   R3_ANCHOR_PRIVATE_KEY   low-value hot wallet (0x-hex) — anchor only
//   BASE_RPC_URL            RPC endpoint for the target chain
//   R3_ANCHOR_CHAIN         "base-sepolia" (default) | "base"
//
// viem is lazy-imported inside the functions below, so the rest of the
// reference (build / verify) keeps zero chain dependency.

import { readFile, writeFile } from "fs/promises";
import { canonicalize } from "json-canonicalize";

const ANCHOR_MAGIC = "5233"; // ASCII "R3"
const ANCHOR_VERSION = "01"; // calldata format v1

type ChainName = "base" | "base-sepolia";

interface AnchorRecord {
  chain: ChainName;
  tx_hash: string;
  block_number: number;
  calldata: string;
}

/** Resolve the configured target chain (defaults to Base Sepolia testnet). */
function resolveChain(): ChainName {
  const c = (process.env.R3_ANCHOR_CHAIN || "base-sepolia").toLowerCase();
  if (c === "base" || c === "base-mainnet" || c === "mainnet") return "base";
  return "base-sepolia";
}

/** Build the anchor calldata for a Merkle root. */
export function anchorCalldata(merkleRoot: string): string {
  const root = merkleRoot.replace(/^0x/, "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(root)) {
    throw new Error(`R+3 anchor: merkle_root must be 32-byte 0x-hex, got "${merkleRoot}"`);
  }
  return "0x" + ANCHOR_MAGIC + ANCHOR_VERSION + root;
}

/**
 * Anchor a Merkle root on Base.
 *
 * Sends a 0-value self-transaction whose calldata commits the root, waits
 * for it to be mined, and returns a record suitable for `bundle.anchor`.
 */
export async function anchorRoot(merkleRoot: string): Promise<AnchorRecord> {
  const pk = process.env.R3_ANCHOR_PRIVATE_KEY;
  const rpc = process.env.BASE_RPC_URL;
  if (!pk || !rpc) {
    throw new Error("R+3 anchor: set R3_ANCHOR_PRIVATE_KEY and BASE_RPC_URL");
  }

  const chainName = resolveChain();
  const calldata = anchorCalldata(merkleRoot);

  // —— production path (viem) ——
  const { createWalletClient, http } = await import("viem");
  const { privateKeyToAccount } = await import("viem/accounts");
  const { base, baseSepolia } = await import("viem/chains");
  const chain = chainName === "base" ? base : baseSepolia;

  const account = privateKeyToAccount(
    (pk.startsWith("0x") ? pk : "0x" + pk) as `0x${string}`
  );
  const client = createWalletClient({ account, chain, transport: http(rpc) });

  const txHash = await client.sendTransaction({
    to: account.address,        // 0-value self-tx; the calldata IS the anchor
    value: 0n,
    data: calldata as `0x${string}`,
  });

  // Wait for inclusion via a public client on the same transport.
  const { createPublicClient } = await import("viem");
  const pub = createPublicClient({ chain, transport: http(rpc) });
  const receipt = await pub.waitForTransactionReceipt({ hash: txHash });

  return {
    chain: chainName,
    tx_hash: txHash,
    block_number: Number(receipt.blockNumber),
    calldata,
  };
}

/**
 * Verify a bundle's on-chain anchor: read the anchor tx's calldata on Base
 * and confirm it commits exactly this bundle's Merkle root.
 *
 * Read-only — needs only BASE_RPC_URL, no private key. Returns false (rather
 * than throwing) when the anchor does not resolve or does not match, so the
 * verifier can report it as a failed check.
 */
export async function verifyAnchor(bundle: any): Promise<boolean> {
  const anchor = bundle?.anchor;
  const root = bundle?.header?.merkle_root;
  if (!anchor?.tx_hash || !root) return false;

  const rpc = process.env.BASE_RPC_URL;
  if (!rpc) {
    throw new Error("R+3 anchor verify: set BASE_RPC_URL to resolve the anchor on-chain");
  }

  const { createPublicClient, http } = await import("viem");
  const { base, baseSepolia } = await import("viem/chains");
  const chain = anchor.chain === "base" ? base : baseSepolia;
  const pub = createPublicClient({ chain, transport: http(rpc) });

  const tx = await pub.getTransaction({ hash: anchor.tx_hash as `0x${string}` });
  if (!tx) return false;

  // The tx must be mined and its calldata must equal the expected anchor.
  const expected = anchorCalldata(root).toLowerCase();
  const actual = (tx.input || "").toLowerCase();
  return tx.blockNumber != null && actual === expected;
}

// ── CLI ──────────────────────────────────────────────────────────────

if (require.main === module) {
  (async () => {
    const args = process.argv.slice(2);
    const bundlePath = args[0];
    const outIdx = args.indexOf("--out");
    const outPath = outIdx >= 0 ? args[outIdx + 1] : "bundle-anchored.json";
    const verifyOnly = args.includes("--verify");

    if (!bundlePath) {
      console.error("Usage: r3-anchor <bundle.json> [--out bundle-anchored.json] [--verify]");
      process.exit(1);
    }

    const bundle = JSON.parse(await readFile(bundlePath, "utf-8"));

    if (verifyOnly) {
      const ok = await verifyAnchor(bundle);
      console.log(ok
        ? `✓ anchor verified — ${bundle.anchor?.chain} tx ${bundle.anchor?.tx_hash} commits ${bundle.header.merkle_root}`
        : "✗ anchor verification FAILED — calldata does not commit this bundle's Merkle root");
      process.exit(ok ? 0 : 2);
    }

    console.log(`Anchoring R+3 bundle ${bundle.header.bundle_id} on ${resolveChain()} …`);
    console.log(`  merkle root: ${bundle.header.merkle_root}`);

    const anchor = await anchorRoot(bundle.header.merkle_root);
    bundle.anchor = anchor;

    await writeFile(outPath, canonicalize(bundle));
    console.log(`✓ anchored — ${anchor.chain} tx ${anchor.tx_hash} @ block ${anchor.block_number}`);
    console.log(`  written to ${outPath}`);
  })().catch((e) => {
    console.error("R+3 anchor failed:", e.message);
    process.exit(1);
  });
}
