// R+3 reference — adversarial test suite.
// Builds a valid bundle, then applies a battery of attacks and asserts the
// verifier REJECTS each one. A test "passes" when the attack is correctly
// rejected (i.e. verification fails / the inclusion check fails).
// Run: npx tsx test/adversarial.test.ts

import * as ed from "@noble/ed25519";
import { buildBundle, bundleHash } from "../builder/build-bundle";
import { verifyBundle, verifyBundleStrict } from "../verifier/verify-bundle";
import { buildTree, proveInclusion, verifyInclusion } from "../lib/merkle";

let pass = 0, fail = 0;
function attack(name: string, rejected: boolean, note = "") {
  if (rejected) { pass++; console.log(`  [ ok ]  ATTACK REJECTED   ${name}${note ? "  — " + note : ""}`); }
  else { fail++; console.log(`  [fail]  ATTACK SLIPPED THROUGH  ${name}${note ? "  — " + note : ""}`); }
}
// Positive-case assertion: a legitimate bundle MUST verify.
function expectOk(name: string, ok: boolean, note = "") {
  if (ok) { pass++; console.log(`  [ ok ]  ACCEPTED          ${name}${note ? "  — " + note : ""}`); }
  else { fail++; console.log(`  [fail]  WRONGLY REJECTED   ${name}${note ? "  — " + note : ""}`); }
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

const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x));

(async () => {
  console.log("\nR+3 reference — ADVERSARIAL test suite (tamper / forge / mutate)\n");

  const sk = ed.utils.randomPrivateKey();
  const receipts = [0, 1, 2, 3, 4].map(mkReceipt);

  // ── build a known-good bundle ──────────────────────────────────────
  const bundle = await buildBundle({
    receipts,
    issuerId: "did:dcs:operator",
    periodStart: "2026-05-01T00:00:00.000Z",
    periodEnd: "2026-05-31T23:59:59.000Z",
    sequence: 1,
    prevBundleHash: "0x" + "0".repeat(64),
    signingKey: sk,
  });

  // sanity: the clean bundle must verify, else the suite is meaningless
  const baseline = await verifyBundle(bundle, { receipts });
  if (!baseline.ok) {
    console.error("FATAL: baseline bundle does not verify — cannot run adversarial suite");
    for (const c of baseline.checks) console.error(`   ${c.ok ? "ok" : "FAIL"}  ${c.name}: ${c.detail}`);
    process.exit(1);
  }
  console.log("  baseline: clean bundle verifies OK — running attacks\n");

  // ── Attack 1: tampered bundle field ─────────────────────────────────
  // Alter receipt_count and period_end AFTER signing. The signature is over
  // the canonical header, so any header mutation invalidates it. We also pass
  // receipts so the receipt_count mismatch is independently caught.
  {
    const b = clone(bundle);
    b.header.receipt_count = 999;
    b.header.period_end = "2099-12-31T23:59:59.000Z";
    const r = await verifyBundle(b, { receipts });
    attack("1. tampered header field (receipt_count + period_end)", !r.ok,
      `sig=${r.checks.find(c => c.name === "operator signature")?.ok ? "ok" : "fail"}, ` +
      `merkle=${r.checks.find(c => c.name === "merkle root")?.ok ? "ok" : "fail"}`);
  }

  // ── Attack 2: wrong Merkle root ─────────────────────────────────────
  // Replace merkle_root with an unrelated hash. Caught two ways: (a) the
  // header signature no longer validates; (b) the root no longer recomputes
  // from the receipts.
  {
    const b = clone(bundle);
    b.header.merkle_root = "0x" + "de".repeat(32);
    const r = await verifyBundle(b, { receipts });
    attack("2. wrong merkle_root in header", !r.ok,
      `merkle=${r.checks.find(c => c.name === "merkle root")?.ok ? "ok" : "fail"}`);
  }

  // ── Attack 3: forged / flipped signature ────────────────────────────
  // Flip a single byte of the Ed25519 bundle signature; the header is
  // untouched but the signature must no longer verify.
  {
    const b = clone(bundle);
    const sig = b.signature.replace(/^0x/, "");
    const flipped = (parseInt(sig.substr(0, 2), 16) ^ 0xff).toString(16).padStart(2, "0");
    b.signature = "0x" + flipped + sig.slice(2);
    const r = await verifyBundle(b, { receipts });
    const sigCheck = r.checks.find(c => c.name === "operator signature");
    attack("3. flipped byte in bundle signature", !r.ok && sigCheck?.ok === false,
      `signature check ${sigCheck?.ok ? "PASSED (bad)" : "rejected"}`);
  }

  // ── Attack 4: mutated inclusion proof ───────────────────────────────
  // Corrupt one sibling hash in a Merkle inclusion proof. verifyInclusion
  // must return false against the genuine root.
  {
    const tree = buildTree(receipts);
    const proof = proveInclusion(tree, 2);
    const good = verifyInclusion(proof, tree.root);
    // corrupt the first sibling hash
    const badProof = clone(proof);
    const h = badProof.path[0].hash.replace(/^0x/, "");
    const flipped = (parseInt(h.substr(0, 2), 16) ^ 0xff).toString(16).padStart(2, "0");
    badProof.path[0].hash = "0x" + flipped + h.slice(2);
    const bad = verifyInclusion(badProof, tree.root);
    attack("4. corrupted sibling hash in inclusion proof", good && !bad,
      `clean proof=${good ? "ok" : "FAIL"}, corrupted proof=${bad ? "ACCEPTED (bad)" : "rejected"}`);
  }

  // ── Attack 5: receipt swap ──────────────────────────────────────────
  // Swap one receipt for a different valid receipt WITHOUT updating the
  // root/signature. The new receipt keeps the same ts+receipt_id so sort
  // order is unchanged — only the leaf content differs. The recomputed root
  // must diverge from the (still-signed) stated root.
  {
    const swapped = receipts.map(clone);
    swapped[2] = {
      ...swapped[2],                 // same receipt_id + ts -> same sort slot
      agent_id: "did:dcs:agent-EVIL",
      action: "exfiltrate.secrets",
      payload_hash: "0x" + "99".repeat(32),
    };
    const r = await verifyBundle(bundle, { receipts: swapped });
    attack("5. receipt swapped without re-rooting", !r.ok,
      `merkle=${r.checks.find(c => c.name === "merkle root")?.ok ? "ok" : "fail"}`);
  }

  // ── Attack 6: broken predecessor-hash ───────────────────────────────
  // Build a sequence-2 bundle that chains to bundle #1, then corrupt its
  // prev_bundle_hash. With the real predecessor supplied, verifyBundle's
  // "sequence" check must flag the broken link.
  {
    const receipts2 = [5, 6].map(mkReceipt);
    const bundle2 = await buildBundle({
      receipts: receipts2,
      issuerId: "did:dcs:operator",
      periodStart: "2026-06-01T00:00:00.000Z",
      periodEnd: "2026-06-30T23:59:59.000Z",
      sequence: 2,
      prevBundleHash: bundleHash(bundle),
      signingKey: sk,
    });
    // corrupt prev_bundle_hash after signing
    const b2 = clone(bundle2);
    b2.header.prev_bundle_hash = "0x" + "77".repeat(32);
    const r = await verifyBundle(b2, { receipts: receipts2, prevBundle: bundle });
    const seqCheck = r.checks.find(c => c.name === "sequence");
    // Honest reporting: the verifier DOES check predecessor chaining, but
    // ONLY when prevBundle is supplied. Without --prev the chain link is
    // silently "unchecked" — a swapped/forked-history bundle would pass.
    attack("6. corrupted predecessor_hash (prevBundle supplied)", !r.ok,
      `sequence check ${seqCheck?.ok ? "PASSED (bad)" : "rejected"}`);

    // GAP PROBE: same corruption, but verifier run WITHOUT the predecessor.
    const rNoPrev = await verifyBundle(b2, { receipts: receipts2 });
    const seqNoPrev = rNoPrev.checks.find(c => c.name === "sequence");
    if (rNoPrev.ok) {
      console.log(`  [GAP ]  predecessor chaining is UNCHECKED when --prev is omitted: ` +
        `corrupted prev_bundle_hash bundle still verifies OK ` +
        `(sequence check: "${seqNoPrev?.detail}"). A verifier that does not ` +
        `supply the predecessor cannot detect history forks/rollback.`);
    }
  }

  // ── Attack 7: history fork / rollback — STRICT MODE ─────────────────
  // The Phase 1.5 fix. In strict mode the verifier MUST be given the
  // predecessor; a non-genesis bundle with no predecessor cannot rule out a
  // silently-skipped or replaced ancestor, so strict mode must REJECT it.
  {
    const receipts2 = [5, 6].map(mkReceipt);
    const bundle2 = await buildBundle({
      receipts: receipts2,
      issuerId: "did:dcs:operator",
      periodStart: "2026-06-01T00:00:00.000Z",
      periodEnd: "2026-06-30T23:59:59.000Z",
      sequence: 2,
      prevBundleHash: bundleHash(bundle),
      signingKey: sk,
    });

    // (a) strict mode rejects a bundle whose predecessor is MISSING.
    const rMissing = await verifyBundleStrict(bundle2, { receipts: receipts2 });
    const seqMissing = rMissing.checks.find(c => c.name === "sequence");
    attack("7a. strict mode — non-genesis bundle with NO predecessor", !rMissing.ok,
      `sequence check ${seqMissing?.ok ? "PASSED (bad)" : "rejected"}`);

    // (b) strict mode rejects a BROKEN predecessor_hash (predecessor supplied).
    const b2 = clone(bundle2);
    b2.header.prev_bundle_hash = "0x" + "77".repeat(32);
    const rBroken = await verifyBundleStrict(b2, { receipts: receipts2, prevBundle: bundle });
    const seqBroken = rBroken.checks.find(c => c.name === "sequence");
    attack("7b. strict mode — broken predecessor_hash", !rBroken.ok,
      `sequence check ${seqBroken?.ok ? "PASSED (bad)" : "rejected"}`);

    // (b') strict mode also rejects a broken hash against a trusted prevBundleHash.
    const rBrokenHash = await verifyBundleStrict(b2, {
      receipts: receipts2,
      prevBundleHash: bundleHash(bundle),
    });
    attack("7b'. strict mode — broken predecessor_hash vs trusted prevBundleHash", !rBrokenHash.ok,
      `sequence check ${rBrokenHash.checks.find(c => c.name === "sequence")?.ok ? "PASSED (bad)" : "rejected"}`);

    // (c1) strict mode ACCEPTS a correct predecessor chain.
    const rChain = await verifyBundleStrict(bundle2, { receipts: receipts2, prevBundle: bundle });
    expectOk("7c1. strict mode — correct predecessor chain (#2 links to #1)", rChain.ok,
      rChain.checks.find(c => c.name === "sequence")?.detail);

    // (c1') strict mode ACCEPTS the correct chain via trusted prevBundleHash.
    const rChainHash = await verifyBundleStrict(bundle2, {
      receipts: receipts2,
      prevBundleHash: bundleHash(bundle),
    });
    expectOk("7c1'. strict mode — correct chain via trusted prevBundleHash", rChainHash.ok,
      rChainHash.checks.find(c => c.name === "sequence")?.detail);

    // (c2) strict mode ACCEPTS a valid GENESIS bundle (#1, all-zero prev).
    const rGenesis = await verifyBundleStrict(bundle, { receipts });
    expectOk("7c2. strict mode — valid genesis bundle (#1) with no predecessor", rGenesis.ok,
      rGenesis.checks.find(c => c.name === "sequence")?.detail);
  }

  console.log(`\n${"=".repeat(56)}`);
  console.log(`  R+3 ADVERSARIAL: ${pass} passed, ${fail} failed`);
  console.log(`${"=".repeat(56)}\n`);
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => {
  console.error("R+3 adversarial suite error:", e);
  process.exit(1);
});
