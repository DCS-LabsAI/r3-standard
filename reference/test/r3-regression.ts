// R+3 reference — regression test.
// Exercises the full cycle: build a bundle, verify it, then prove that
// tampering (receipt / root / signature / chain) is detected.
// Run: npm test   (tsx test/r3-regression.ts)

import * as ed from "@noble/ed25519";
import { buildBundle, bundleHash } from "../builder/build-bundle";
import { verifyBundle } from "../verifier/verify-bundle";

let pass = 0, fail = 0;
function check(name: string, cond: boolean) {
  if (cond) { pass++; console.log(`  [ ok ]  ${name}`); }
  else { fail++; console.log(`  [fail]  ${name}`); }
}

function mkReceipt(i: number) {
  const day = String(2 + i).padStart(2, "0");
  return {
    receipt_id: `rcpt_${i}`,
    agent_id: "did:dcs:agent-1",
    action: "task.run",
    ts: `2026-05-${day}T00:00:00.000Z`,
    payload_hash: "0x" + "ab".repeat(32),
    signature: "0x" + ((i % 9).toString().repeat(128)),
  };
}

(async () => {
  console.log("\nR+3 reference — regression test (build / verify / tamper / chain)\n");

  const sk = ed.utils.randomPrivateKey();
  const receipts = [0, 1, 2, 3, 4].map(mkReceipt);

  // ── build ──
  const bundle = await buildBundle({
    receipts,
    issuerId: "did:dcs:operator",
    periodStart: "2026-05-01T00:00:00.000Z",
    periodEnd: "2026-05-31T23:59:59.000Z",
    sequence: 1,
    prevBundleHash: "0x" + "0".repeat(64),
    signingKey: sk,
  });
  check("bundle builds (5 receipts)", bundle.header.receipt_count === 5);

  // 1 — clean verify
  let r = await verifyBundle(bundle, { receipts });
  check("valid bundle verifies", r.ok);
  check("every verification check passes", r.checks.every((c) => c.ok));

  // 2 — tampered receipt -> Merkle root no longer recomputes
  const tampered = receipts.map((x) => ({ ...x }));
  tampered[2].action = "task.run.HACKED";
  r = await verifyBundle(bundle, { receipts: tampered });
  check("tampered receipt -> Merkle check fails", !r.ok);

  // 3 — tampered Merkle root in header
  const bRoot = JSON.parse(JSON.stringify(bundle));
  bRoot.header.merkle_root = "0x" + "00".repeat(32);
  r = await verifyBundle(bRoot, { receipts });
  check("tampered Merkle root -> verification fails", !r.ok);

  // 4 — tampered operator signature
  const bSig = JSON.parse(JSON.stringify(bundle));
  bSig.signature = "0x" + "11".repeat(64);
  r = await verifyBundle(bSig, { receipts });
  check("tampered operator signature -> verification fails", !r.ok);

  // 5 — verify without receipts (structure + signature only)
  r = await verifyBundle(bundle, {});
  check("structure + signature verify without receipts", r.ok);

  // 6 — chain: sequence-2 bundle with correct prev_bundle_hash
  const prevHash = bundleHash(bundle);
  const receipts2 = [5, 6].map(mkReceipt);
  const bundle2 = await buildBundle({
    receipts: receipts2,
    issuerId: "did:dcs:operator",
    periodStart: "2026-06-01T00:00:00.000Z",
    periodEnd: "2026-06-30T23:59:59.000Z",
    sequence: 2,
    prevBundleHash: prevHash,
    signingKey: sk,
  });
  r = await verifyBundle(bundle2, { receipts: receipts2, prevBundle: bundle });
  check("sequence-2 bundle chains correctly to bundle 1", r.ok);

  // 7 — broken chain: wrong prev_bundle_hash
  const bundle2bad = await buildBundle({
    receipts: receipts2,
    issuerId: "did:dcs:operator",
    periodStart: "2026-06-01T00:00:00.000Z",
    periodEnd: "2026-06-30T23:59:59.000Z",
    sequence: 2,
    prevBundleHash: "0x" + "99".repeat(32),
    signingKey: sk,
  });
  r = await verifyBundle(bundle2bad, { receipts: receipts2, prevBundle: bundle });
  check("wrong prev_bundle_hash -> chain check fails", !r.ok);

  // 8 — empty receipt set is refused
  let threw = false;
  try {
    await buildBundle({
      receipts: [],
      issuerId: "did:dcs:operator",
      periodStart: "2026-07-01T00:00:00.000Z",
      periodEnd: "2026-07-31T23:59:59.000Z",
      sequence: 3,
      prevBundleHash: prevHash,
      signingKey: sk,
    });
  } catch { threw = true; }
  check("empty receipt set is refused", threw);

  console.log(`\n${"=".repeat(52)}`);
  console.log(`  R+3 RESULT: ${pass} passed, ${fail} failed`);
  console.log(`${"=".repeat(52)}\n`);
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => {
  console.error("R+3 regression error:", e);
  process.exit(1);
});
