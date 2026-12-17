/** T8 authority identity: a stable join key that survives revocation and
 * distinguishes mandates that share policy terms. Mirrors the Python suite. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Buffer } from "node:buffer";

import { ref, canonicalise } from "../dist/jcs.js";
import { guardrailRef } from "../dist/l1.js";
import { parse } from "../dist/time.js";
import { makeIntent, approve } from "../dist/intent.js";
import * as keys from "../dist/keys.js";
import { issueMandate, revoke, verifyMandate, MandateError } from "../dist/mandate.js";
import { Ledger } from "../dist/ledger.js";
import { Guard, GuardError, policyBoundRef } from "../dist/guard.js";
import { verifyDecision, verifySettlement } from "../dist/verify.js";
import { bindSettlement } from "../dist/receipt.js";

const FIXED_PRIV = Buffer.from(Array.from({ length: 32 }, (_, i) => i)).toString("base64url");
const NOW = parse("2026-11-24T03:00:00Z");
const EXPIRES = "2026-11-24T04:00:00Z";
const AGENT = ref({ type: "agent", id: "matrix-agent" });
const PAYER = "0x00000000000000000000000000000000DEADBEEF";

function mkEnv(opts = {}) {
  const base = {
    payer: PAYER, cap: opts.cap ?? "1000", humanPriv: FIXED_PRIV, period: "monthly",
    payee: opts.payee ?? "*", maxPerCharge: opts.maxPerCharge ?? null,
    scope: null, now: NOW, ttlSecs: 31_536_000,
  };
  if (opts.issuer !== undefined || opts.delegatee !== undefined) {
    base.issuer = opts.issuer;
    base.delegatee = opts.delegatee;
  }
  return issueMandate(base);
}

function setup(opts = {}) {
  const env = mkEnv(opts);
  const dir = mkdtempSync(join(tmpdir(), "guard-auth-"));
  const led = new Ledger(join(dir, "l.jsonl"));
  const g = new Guard(env, led, AGENT, () => NOW);
  const allow = guardrailRef(AGENT, env.mandate_ref, policyBoundRef(env), "ALLOW");
  return { env, led, g, allow, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

function intentFor(env, chargeId, amount = 100) {
  return makeIntent({
    chargeId, mandateRef: env.mandate_ref, payee: "vendor-1",
    amount, asset: "USDC", at: NOW, scope: null,
  });
}

test("envelope without identity carries no issuer or delegatee", () => {
  const env = mkEnv();
  assert.ok(!("issuer" in env) && !("delegatee" in env));
});

test("identity is signed into the envelope and verifies", () => {
  const env = mkEnv({ issuer: "iss-A", delegatee: "dlg-B" });
  assert.equal(env.issuer, "iss-A");
  assert.equal(env.delegatee, "dlg-B");
  const [ok, reasons] = verifyMandate(env, NOW);
  assert.equal(ok, true, reasons.join("; "));
});

test("partial identity is refused", () => {
  assert.throws(
    () => issueMandate({ payer: PAYER, cap: "1000", humanPriv: FIXED_PRIV, issuer: "x", now: NOW }),
    MandateError,
  );
});

test("signed partial identity envelope is refused", () => {
  const env = mkEnv();
  const body = { ...env };
  delete body.sig;
  body.delegatee = "dlg-B";
  body.sig = keys.sign(FIXED_PRIV, canonicalise(body));
  const [ok, reasons] = verifyMandate(body, NOW);
  assert.equal(ok, false);
  assert.ok(reasons.some((x) => x.includes("issuer and delegatee")), reasons.join("; "));
});

test("signed empty identity envelope is refused", () => {
  for (const field of ["issuer", "delegatee"]) {
    const env = mkEnv({ issuer: "iss-A", delegatee: "dlg-B" });
    const body = { ...env };
    delete body.sig;
    body[field] = "";
    body.sig = keys.sign(FIXED_PRIV, canonicalise(body));
    const [ok, reasons] = verifyMandate(body, NOW);
    assert.equal(ok, false, field);
    assert.ok(reasons.some((x) => x.includes("non-empty strings")), `${field}: ${reasons.join("; ")}`);
  }
});

test("verifier rejects a partial identity envelope", () => {
  const s = setup({ issuer: "iss-A", delegatee: "dlg-B" });
  try {
    const i = intentFor(s.env, "c-1");
    const r = s.g.decide(i, approve(s.allow, i, FIXED_PRIV, EXPIRES));
    const partial = { ...s.env };
    delete partial.delegatee;
    const [ok, reasons] = verifyDecision(partial, r, s.led.snapshot());
    assert.equal(ok, false);
    assert.ok(reasons.some((x) => x.includes("issuer and delegatee must be supplied together")), reasons.join("; "));
  } finally { s.cleanup(); }
});

test("setEnvelope rejects a malformed revoked identity envelope", () => {
  const s = setup({ issuer: "iss-A", delegatee: "dlg-B" });
  try {
    const bad = { ...revoke(s.env, FIXED_PRIV) };
    delete bad.sig;
    delete bad.delegatee;
    bad.sig = keys.sign(FIXED_PRIV, canonicalise(bad));
    assert.throws(() => s.g.setEnvelope(bad), GuardError);
  } finally { s.cleanup(); }
});

test("setEnvelope rejects an expired active envelope", () => {
  const s = setup({ issuer: "iss-A", delegatee: "dlg-B" });
  try {
    const expired = { ...s.env };
    delete expired.sig;
    expired.expires_at = "2026-11-24T02:00:00Z";
    expired.sig = keys.sign(FIXED_PRIV, canonicalise(expired));
    assert.throws(() => s.g.setEnvelope(expired), GuardError);
  } finally { s.cleanup(); }
});

test("setEnvelope accepts a late revocation after expiry", () => {
  const s = setup({ issuer: "iss-A", delegatee: "dlg-B" });
  try {
    const late = { ...revoke(s.env, FIXED_PRIV) };
    delete late.sig;
    late.expires_at = "2026-11-24T02:00:00Z";
    late.sig = keys.sign(FIXED_PRIV, canonicalise(late));
    s.g.setEnvelope(late);
    assert.equal(s.g.envelope.revocation_state, "revoked");
  } finally { s.cleanup(); }
});

test("verifier refuses non-canonicalisable authority identity", () => {
  const s = setup({ issuer: "iss-A", delegatee: "dlg-B" });
  try {
    const i = intentFor(s.env, "c-1");
    const r = s.g.decide(i, approve(s.allow, i, FIXED_PRIV, EXPIRES));
    const badEnv = { ...s.env, issuer: "\ud800" };
    const [ok, reasons] = verifyDecision(badEnv, r, s.led.snapshot());
    assert.equal(ok, false);
    assert.ok(reasons.some((x) => x.includes("ref: cannot recompute authority_ref")), reasons.join("; "));
  } finally { s.cleanup(); }
});

test("verifyMandate preserves identity reasons alongside an L1 refusal", () => {
  const env = mkEnv({ issuer: "iss-A", delegatee: "dlg-B" });
  const bad = { ...env };
  delete bad.delegatee;
  bad.payer = "";
  const [ok, reasons] = verifyMandate(bad);
  assert.equal(ok, false);
  assert.ok(reasons.some((x) => x.includes("issuer and delegatee must be supplied together")), reasons.join("; "));
  assert.ok(reasons.some((x) => x.startsWith("l1:")), reasons.join("; "));
});

test("empty identity strings are refused", () => {
  assert.throws(
    () => issueMandate({ payer: PAYER, cap: "1000", humanPriv: FIXED_PRIV, issuer: "", delegatee: "dlg-B", now: NOW }),
    MandateError,
  );
});

test("tampered identity is refused offline", () => {
  const env = mkEnv({ issuer: "iss-A", delegatee: "dlg-B" });
  const bad = { ...env, issuer: "iss-EVE" };
  const [ok, reasons] = verifyMandate(bad, NOW);
  assert.equal(ok, false);
  assert.ok(reasons.some((x) => x.startsWith("sig:")), reasons.join("; "));
});

test("authority_ref is stable across revocation", () => {
  const s = setup({ issuer: "iss-A", delegatee: "dlg-B" });
  try {
    const before = s.g.authorityRef_;
    assert.ok(before, "guard must carry an authority identity");
    s.g.setEnvelope(revoke(s.env, FIXED_PRIV));
    assert.equal(s.g.authorityRef_, before);
  } finally { s.cleanup(); }
});

test("authority_ref is distinct across issuer pairs", () => {
  const a = setup({ issuer: "iss-A", delegatee: "dlg-B" });
  const b = setup({ issuer: "iss-C", delegatee: "dlg-B" });
  try {
    assert.notEqual(a.g.authorityRef_, b.g.authorityRef_);
  } finally { a.cleanup(); b.cleanup(); }
});

test("authority_ref distinguishes mandates that share policy terms", () => {
  // The T8 point: a digest of common policy terms collides for distinct
  // mandates; the authority identity does not.
  const a = setup({ payee: "vendor-1", issuer: "iss-A", delegatee: "dlg-B" });
  const b = setup({ payee: "vendor-1", issuer: "iss-X", delegatee: "dlg-Y" });
  try {
    assert.equal(a.g.policyRef, b.g.policyRef); // the terms digest collides
    assert.notEqual(a.g.authorityRef_, b.g.authorityRef_); // the identity does not
  } finally { a.cleanup(); b.cleanup(); }
});

test("ALLOW receipt carries the authority_ref and verifies", () => {
  const s = setup({ issuer: "iss-A", delegatee: "dlg-B" });
  try {
    const i = intentFor(s.env, "c-1");
    const r = s.g.decide(i, approve(s.allow, i, FIXED_PRIV, EXPIRES));
    assert.equal(r.verdict, "ALLOW");
    assert.equal(r.authority_ref, s.g.authorityRef_);
    const [ok, reasons] = verifyDecision(s.env, r, s.led.snapshot());
    assert.equal(ok, true, reasons.join("; "));
  } finally { s.cleanup(); }
});

test("tampered receipt authority_ref is refused offline", () => {
  const s = setup({ issuer: "iss-A", delegatee: "dlg-B" });
  try {
    const i = intentFor(s.env, "c-1");
    const r = s.g.decide(i, approve(s.allow, i, FIXED_PRIV, EXPIRES));
    const bad = {
      ...r,
      authority_ref: ref({ type: "algovoi_authority", version: "1", issuer: "iss-EVE", delegatee: "dlg-EVE" }),
    };
    const { receipt_ref: _rr, ...body } = bad;
    bad.receipt_ref = ref(body);
    const [ok, reasons] = verifyDecision(s.env, bad, s.led.snapshot());
    assert.equal(ok, false);
    assert.ok(reasons.some((x) => x.includes("authority_ref does not recompute")), reasons.join("; "));
  } finally { s.cleanup(); }
});

test("stripped receipt authority_ref is refused offline", () => {
  const s = setup({ issuer: "iss-A", delegatee: "dlg-B" });
  try {
    const i = intentFor(s.env, "c-1");
    const r = s.g.decide(i, approve(s.allow, i, FIXED_PRIV, EXPIRES));
    const { authority_ref: _ar, receipt_ref: _rr, ...stripped } = r;
    stripped.receipt_ref = ref(stripped);
    const [ok, reasons] = verifyDecision(s.env, stripped, s.led.snapshot());
    assert.equal(ok, false);
    assert.ok(reasons.some((x) => x.includes("authority_ref does not recompute")), reasons.join("; "));
  } finally { s.cleanup(); }
});

test("no-identity envelope rejects a receipt carrying authority_ref", () => {
  const s = setup();
  try {
    const i = intentFor(s.env, "c-1");
    const r = s.g.decide(i, approve(s.allow, i, FIXED_PRIV, EXPIRES));
    const bad = {
      ...r,
      authority_ref: ref({ type: "algovoi_authority", version: "1", issuer: "iss-EVE", delegatee: "dlg-EVE" }),
    };
    const { receipt_ref: _rr, ...body } = bad;
    bad.receipt_ref = ref(body);
    const [ok, reasons] = verifyDecision(s.env, bad, s.led.snapshot());
    assert.equal(ok, false);
    assert.ok(reasons.some((x) => x.includes("authority_ref does not recompute")), reasons.join("; "));
  } finally { s.cleanup(); }
});

test("settlement receipt carries the authority_ref and verifies", () => {
  const s = setup({ issuer: "iss-A", delegatee: "dlg-B" });
  try {
    const i = intentFor(s.env, "c-1");
    const r = s.g.decide(i, approve(s.allow, i, FIXED_PRIV, EXPIRES));
    const st = bindSettlement(r, "tx:0xabc123");
    assert.equal(st.authority_ref, r.authority_ref);
    const [ok, reasons] = verifySettlement(s.env, r, st, s.led.snapshot());
    assert.equal(ok, true, reasons.join("; "));
  } finally { s.cleanup(); }
});

test("tampered settlement authority_ref is refused", () => {
  const s = setup({ issuer: "iss-A", delegatee: "dlg-B" });
  try {
    const i = intentFor(s.env, "c-1");
    const r = s.g.decide(i, approve(s.allow, i, FIXED_PRIV, EXPIRES));
    const st = bindSettlement(r, "tx:0xabc123");
    const bad = {
      ...st,
      authority_ref: ref({ type: "algovoi_authority", version: "1", issuer: "iss-EVE", delegatee: "dlg-EVE" }),
    };
    const { settlement_receipt_ref: _sr, ...body } = bad;
    bad.settlement_receipt_ref = ref(body);
    const [ok, reasons] = verifySettlement(s.env, r, bad, s.led.snapshot());
    assert.equal(ok, false);
    assert.ok(reasons.some((x) => x.includes("authority_ref mismatch")), reasons.join("; "));
  } finally { s.cleanup(); }
});

test("without identity, no authority_ref appears anywhere", () => {
  const s = setup();
  try {
    const i = intentFor(s.env, "c-1");
    const r = s.g.decide(i, approve(s.allow, i, FIXED_PRIV, EXPIRES));
    assert.equal(r.verdict, "ALLOW");
    assert.ok(!("authority_ref" in r));
    assert.equal(verifyDecision(s.env, r, s.led.snapshot())[0], true);
    const st = bindSettlement(r, "tx:0xabc123");
    assert.ok(!("authority_ref" in st));
    assert.equal(verifySettlement(s.env, r, st, s.led.snapshot())[0], true);
  } finally { s.cleanup(); }
});