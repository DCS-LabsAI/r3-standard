# R+3 Reference Implementation (v0.1)

**Spec:** [dcslabs.ai/standard/r3](https://dcslabs.ai/standard/r3)
**Status:** Working reference implementation — Merkle bundle builder + Ed25519 signer + verifier + on-chain anchor helper. All standard cryptography; no trusted setup needed (unlike R+4).

## What R+3 does

R+3 aggregates many R+2 receipts into one **tamper-evident audit bundle**:
a SHA-256 Merkle tree over the receipts, an Ed25519 signature by the operator,
a monotonic sequence number linking each bundle to its predecessor, and an
optional on-chain anchor of the Merkle root on Base mainnet.

Where R+2 makes every action signable, **R+3 makes every audit period provable.**

## What's here

```
r3-reference/
├── README.md                  # this file
├── lib/
│   └── merkle.ts              # SHA-256 binary Merkle tree (build, root, proof, verify)
├── builder/
│   └── build-bundle.ts        # R+2 receipts → signed R+3 bundle
├── verifier/
│   └── verify-bundle.ts       # verify an R+3 bundle end-to-end
├── anchor/
│   └── anchor.ts              # optional: anchor the Merkle root on Base mainnet
└── example-bundle.json        # a complete worked R+3 bundle
```

## Bundle lifecycle

1. **Collect** — gather all R+2 receipts for the audit period (e.g. May 2026).
2. **Build** — `build-bundle.ts` canonicalises each receipt (RFC 8785), hashes it
   to a Merkle leaf, builds the SHA-256 Merkle tree, and computes the root.
3. **Sign** — the operator signs the bundle header (root + period + sequence +
   prev-bundle-hash) with Ed25519.
4. **Anchor** (optional) — `anchor.ts` writes the Merkle root to Base mainnet in
   one transaction, making the bundle independently verifiable forever.
5. **Verify** — `verify-bundle.ts` checks: Merkle root recomputes, signature is
   valid, sequence number is monotonic, prev-hash links correctly, and (if
   present) the on-chain anchor resolves.

## Quickstart (when published to npm)

```bash
npm install @trdnetwork/r3-bundle

# Build a bundle from a directory of R+2 receipts
npx r3-build ./receipts-may-2026/ --period 2026-05 --out bundle.json

# Verify it
npx r3-verify bundle.json
# → [ ok ] merkle root        recomputed · match
# → [ ok ] operator signature ed25519 · valid
# → [ ok ] sequence           monotonic · links to #41
# → [ ok ] on-chain anchor    Base tx 0x… · confirmed
```

## Dependencies

- `@noble/hashes` — SHA-256 (audited, zero-dependency)
- `@noble/ed25519` — Ed25519 signing/verification (audited)
- `json-canonicalize` — RFC 8785 JSON Canonicalisation Scheme
- `viem` — Base mainnet interaction (anchor only)

## License

MIT — same as R+2 and the R+4 spec.
