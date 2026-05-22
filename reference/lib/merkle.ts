// SPDX-License-Identifier: MIT
//
// R+3 reference — SHA-256 binary Merkle tree
//
// Spec: https://dcslabs.ai/standard/r3  §5 Merkle Tree Construction
//
// Construction rules (must match the spec exactly, or roots won't agree):
//  - Leaf hash:     SHA-256( 0x00 || canonical_receipt_bytes )
//  - Internal hash: SHA-256( 0x01 || left || right )
//  - The 0x00 / 0x01 domain-separation prefixes prevent second-preimage
//    attacks where a leaf could be passed off as an internal node.
//  - Odd node at any level: the last node is promoted (carried up) unchanged,
//    NOT duplicated. Duplication enables a known forgery; promotion does not.
//  - An empty receipt set is rejected — there is nothing to prove.

import { sha256 } from "@noble/hashes/sha256";
import { canonicalize } from "json-canonicalize";

const LEAF_PREFIX = Uint8Array.from([0x00]);
const NODE_PREFIX = Uint8Array.from([0x01]);

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

function toHex(b: Uint8Array): string {
  return "0x" + Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
}

function fromHex(h: string): Uint8Array {
  const s = h.startsWith("0x") ? h.slice(2) : h;
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
}

/** Leaf hash of a single R+2 receipt. RFC 8785 canonical JSON, then prefixed SHA-256. */
export function leafHash(receipt: unknown): Uint8Array {
  const canonical = new TextEncoder().encode(canonicalize(receipt));
  return sha256(concat(LEAF_PREFIX, canonical));
}

/** Internal node hash. */
export function nodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256(concat(NODE_PREFIX, left, right));
}

export interface MerkleTree {
  root: string;                 // 0x-hex
  leaves: string[];             // 0x-hex, in input order
  levels: Uint8Array[][];       // levels[0] = leaves … levels[n] = [root]
}

/**
 * Build a Merkle tree over an ordered list of R+2 receipts.
 * Receipt order is significant and is fixed by the bundle (typically
 * ascending by receipt timestamp, then by receipt hash as tiebreak).
 */
export function buildTree(receipts: unknown[]): MerkleTree {
  if (receipts.length === 0) {
    throw new Error("R+3: cannot build a Merkle tree over zero receipts");
  }

  const leaves = receipts.map(leafHash);
  const levels: Uint8Array[][] = [leaves];

  let current = leaves;
  while (current.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < current.length; i += 2) {
      if (i + 1 < current.length) {
        next.push(nodeHash(current[i], current[i + 1]));
      } else {
        // odd node — promote unchanged (do NOT duplicate)
        next.push(current[i]);
      }
    }
    levels.push(next);
    current = next;
  }

  return {
    root: toHex(current[0]),
    leaves: leaves.map(toHex),
    levels,
  };
}

export interface MerkleProof {
  leafIndex: number;
  leaf: string;                                  // 0x-hex
  path: { hash: string; side: "left" | "right" }[];
}

/** Produce an inclusion proof for the receipt at `index`. */
export function proveInclusion(tree: MerkleTree, index: number): MerkleProof {
  if (index < 0 || index >= tree.leaves.length) {
    throw new Error(`R+3: leaf index ${index} out of range`);
  }
  const path: { hash: string; side: "left" | "right" }[] = [];
  let idx = index;

  for (let level = 0; level < tree.levels.length - 1; level++) {
    const nodes = tree.levels[level];
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1;

    if (siblingIdx < nodes.length) {
      path.push({
        hash: toHex(nodes[siblingIdx]),
        side: isRight ? "left" : "right",
      });
    }
    // if no sibling, this node was promoted — no path entry for this level
    idx = Math.floor(idx / 2);
  }

  return { leafIndex: index, leaf: tree.leaves[index], path };
}

/** Verify an inclusion proof against a known root. Logarithmic — O(log n). */
export function verifyInclusion(proof: MerkleProof, root: string): boolean {
  let acc = fromHex(proof.leaf);
  for (const step of proof.path) {
    const sib = fromHex(step.hash);
    acc = step.side === "left" ? nodeHash(sib, acc) : nodeHash(acc, sib);
  }
  return toHex(acc).toLowerCase() === root.toLowerCase();
}

/** Recompute a root straight from receipts — used by the verifier to detect tampering. */
export function recomputeRoot(receipts: unknown[]): string {
  return buildTree(receipts).root;
}
