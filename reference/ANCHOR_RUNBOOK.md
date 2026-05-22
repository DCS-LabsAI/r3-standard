# R+3 On-Chain Anchor — Base Sepolia Runbook

Anchors an R+3 audit bundle's Merkle root on-chain. After anchoring, the
bundle is verifiable forever against an immutable public ledger — even if
the operator disappears.

The anchor code (`anchor/anchor.ts`) is **fully implemented**. The only step
that cannot be automated is sending the transaction, because it needs a
funded wallet. This runbook is the executable procedure for that step.

Target: **Base Sepolia testnet** (the conformance test plan's anchor lane).
Mainnet is identical — set `R3_ANCHOR_CHAIN=base`.

---

## 1 · One-time setup

```bash
cd dcslabs-site/standard/r3-reference
npm install                       # installs viem (optionalDependency)
```

Create a low-value anchor wallet (anchor-only; never reuse a treasury key):

```bash
node -e 'const v=require("viem/accounts");const a=v.generatePrivateKey();console.log("PK ",a);console.log("ADDR",v.privateKeyToAccount(a).address)'
```

Fund the printed address with a little Base Sepolia ETH from a faucet
(e.g. the Coinbase or Alchemy Base Sepolia faucet). A calldata-only
self-transaction costs a fraction of a cent.

---

## 2 · Environment

```bash
export R3_ANCHOR_PRIVATE_KEY=0x<the PK from step 1>
export BASE_RPC_URL=https://sepolia.base.org      # or your Alchemy/Infura URL
export R3_ANCHOR_CHAIN=base-sepolia               # default; use "base" for mainnet
```

---

## 3 · Build a bundle (if you don't have one)

```bash
npx tsx builder/build-bundle.ts <receipts-dir> --out bundle.json
# the repo also ships example-bundle.json you can anchor directly
```

---

## 4 · Anchor it

```bash
npm run anchor -- bundle.json --out bundle-anchored.json
```

Expected output:

```
Anchoring R+3 bundle r3_2026-05_1 on base-sepolia …
  merkle root: 0x….
✓ anchored — base-sepolia tx 0x…. @ block ……
  written to bundle-anchored.json
```

`bundle-anchored.json` now carries an `anchor` block:
`{ chain, tx_hash, block_number, calldata }`.

The calldata is `0x5233` (`"R3"`) + `01` (format v1) + the 32-byte Merkle
root — a 0-value self-transaction. No contract deployment is required.

---

## 5 · Verify the anchor (anyone, no key)

```bash
# focused anchor check
npx tsx anchor/anchor.ts bundle-anchored.json --verify

# full bundle verification — check 5 now resolves on-chain because BASE_RPC_URL is set
npx tsx verifier/verify-bundle.ts bundle-anchored.json --receipts <receipts-dir>
```

`verify-bundle` check 5 (`on-chain anchor`) reads the tx's calldata on Base
and confirms it commits exactly this bundle's Merkle root. Without
`BASE_RPC_URL` it reports the anchor as present-but-unresolved (still a pass —
the anchor is optional).

---

## 6 · Conformance test-plan rows

This runbook closes the two **On-chain anchor** rows of the R+3 test plan:

| Test | Command | Pass criterion |
|------|---------|----------------|
| Anchor root | step 4 | tx mined; `anchor` block written |
| Verify anchor | step 5 | `--verify` exits 0; check 5 resolves |

Record the resulting `tx_hash` in the roadmap once anchored.

---

## Notes

- **Calldata vs contract.** This reference uses the calldata form because it
  needs no deployed contract. A production deployment MAY instead call a
  dedicated anchor contract that emits `{ bundleId, merkleRoot, sequence }` —
  cheaper to index, identical security. Both are spec-conforming.
- **Key hygiene.** The anchor wallet only ever sends 0-value self-transactions.
  Keep it funded with a few dollars of testnet/mainnet ETH and nothing else.
- **Mainnet.** Set `R3_ANCHOR_CHAIN=base` and use a mainnet RPC. Cost is a few
  cents of gas per anchor.
