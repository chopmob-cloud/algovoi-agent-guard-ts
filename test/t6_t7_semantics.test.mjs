/** T6/T7 semantics: the two properties Arjun's vectors separate, pinned.
 * Mirrors the Python suite.
 *
 * T6 (replay and privacy): execution replay prevention (a duplicate charge_id
 * is refused against the executor's committed effects) and revocation retry
 * idempotence (a revoked mandate refuses a new charge, and retrying never adds
 * a second effect) are DISTINCT mechanisms and are reported separately.
 *
 * T7 (uncertain evidence): the ledger-fault DENY is a runtime fail-closed pin.
 * The offline verifier must not fabricate justification for it; it refuses to
 * certify a DENY it cannot recompute rather than pretending the envelope
 * caused the refusal. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Buffer } from "node:buffer";

import { ref } from "../dist/jcs.js";
import { guardrailRef } from "../dist/l1.js";
import { parse } from "../dist/time.js";
import { makeIntent, approve } from "../dist/intent.js";
import { issueMandate, revoke } from "../dist/mandate.js";
import { Ledger, LedgerError } from "../dist/ledger.js";
import { Guard, policyBoundRef } from "../dist/guard.js";
import { verifyDecision } from "../dist/verify.js";

const FIXED_PRIV = Buffer.from(Array.from({ length: 32 }, (_, i) => i)).toString("base64url");
const NOW = parse("2026-11-24T03:00:00Z");
const EXPIRES = "2026-11-24T04:00:00Z";
const AGENT = ref({ type: "agent", id: "matrix-agent" });

function rig(opts = {}) {
  const env = issueMandate({
    payer: "0x00000000000000000000000000000000DEADBEEF", cap: opts.cap ?? "1000",
    humanPriv: FIXED_PRIV, period: "monthly", payee: "vendor-1",
    maxPerCharge: opts.maxPerCharge ?? "250", scope: null, now: NOW,
  });
  const dir = mkdtempSync(join(tmpdir(), "guard-t67-"));
  const led = new Ledger(join(dir, "l.jsonl"));
  const g = new Guard(env, led, AGENT, () => NOW);
  const allow = guardrailRef(AGENT, env.mandate_ref, policyBoundRef(env), "ALLOW");
  return { env, led, g, allow, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

function intentFor(env, cid, amount = 100) {
  return makeIntent({
    chargeId: cid, mandateRef: env.mandate_ref, payee: "vendor-1",
    amount, asset: "USDC", at: NOW, scope: null,
  });
}

function decide(g, allow, i) {
  return g.decide(i, approve(allow, i, FIXED_PRIV, EXPIRES));
}

// --- T6: replay prevention and revocation idempotence are independent -------

test("replay prevention is the executor property", () => {
  // A duplicate charge_id is refused against the executor's committed effects.
  const s = rig();
  try {
    assert.equal(decide(s.g, s.allow, intentFor(s.env, "c1")).verdict, "ALLOW");
    const r = decide(s.g, s.allow, intentFor(s.env, "c1"));
    assert.equal(r.verdict, "DENY");
    assert.ok(r.reasons.some((x) => x.includes("replay")), r.reasons.join("; "));
    assert.equal(s.led.entries.length, 1); // the replay attempt added no second effect
  } finally { s.cleanup(); }
});

test("revocation idempotence is the receiver property", () => {
  // A revoked mandate refuses a NEW charge; retrying never commits a second effect.
  const s = rig();
  try {
    s.g.setEnvelope(revoke(s.env, FIXED_PRIV));
    const r = decide(s.g, s.allow, intentFor(s.env, "c-new"));
    assert.equal(r.verdict, "DENY");
    assert.ok(r.reasons.some((x) => x.includes("revoked")), r.reasons.join("; "));
    assert.equal(decide(s.g, s.allow, intentFor(s.env, "c-new")).verdict, "DENY"); // retry
    assert.equal(s.led.hasCharge("c-new"), false); // count effects, not attempts
  } finally { s.cleanup(); }
});

test("replay and revocation are distinct mechanisms", () => {
  // The same guard refuses a replay with a replay reason and a revoked mandate
  // with a revocation reason: two properties, reported separately.
  const s = rig();
  try {
    assert.equal(decide(s.g, s.allow, intentFor(s.env, "c1")).verdict, "ALLOW");
    const rReplay = decide(s.g, s.allow, intentFor(s.env, "c1"));
    s.g.setEnvelope(revoke(s.env, FIXED_PRIV));
    const rRevoked = decide(s.g, s.allow, intentFor(s.env, "c2"));
    assert.ok(rReplay.reasons.some((x) => x.includes("replay")), rReplay.reasons.join("; "));
    assert.ok(rRevoked.reasons.some((x) => x.includes("revoked")), rRevoked.reasons.join("; "));
    assert.notDeepEqual(rReplay.reasons, rRevoked.reasons);
  } finally { s.cleanup(); }
});

// --- T7: the ledger-fault DENY is a runtime pin, not an offline claim -------

test("ledger fault DENY is final and commits nothing", () => {
  const s = rig();
  try {
    s.led.append = () => { throw new LedgerError("simulated append failure"); };
    const r = decide(s.g, s.allow, intentFor(s.env, "c-fault"));
    assert.equal(r.verdict, "DENY");
    assert.ok(r.reasons.some((x) => x.startsWith("ledger:")), r.reasons.join("; "));
    assert.equal(s.led.hasCharge("c-fault"), false); // fail closed: nothing committed
  } finally { s.cleanup(); }
});

test("offline verifier refuses to certify a fault DENY it cannot recompute", () => {
  // The fault DENY exists only at runtime. The offline verifier cannot recompute
  // it, so it must refuse to certify the receipt rather than claim the envelope
  // justifies a DENY. This pins the honesty of the runtime-pin caveat.
  const s = rig();
  try {
    s.led.append = () => { throw new LedgerError("simulated append failure"); };
    const r = decide(s.g, s.allow, intentFor(s.env, "c-fault"));
    assert.equal(r.verdict, "DENY");
    const [ok, reasons] = verifyDecision(s.env, r, s.led.snapshot());
    assert.equal(ok, false, "a runtime fault DENY must not be certified as offline-recomputable");
    assert.ok(reasons.length > 0);
  } finally { s.cleanup(); }
});