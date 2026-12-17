import { test } from "node:test";
import assert from "node:assert/strict";
import { formatAmount, IntentError, approvalText } from "../dist/intent.js";

test("formatAmount renders one raw ATTO at nine decimals", () => {
  assert.equal(formatAmount(1, 9), "0.000000001");
  assert.equal(formatAmount(100, 9), "0.000000100");
  assert.equal(formatAmount(250, 9), "0.000000250");
  assert.equal(formatAmount(1_000_000_000, 9), "1.000000000");
});

test("formatAmount renders USDC, zero and eighteen-decimal amounts", () => {
  assert.equal(formatAmount(400, 6), "0.000400");
  assert.equal(formatAmount(0, 6), "0.000000");
  assert.equal(formatAmount(0, 0), "0");
  assert.equal(formatAmount(12345, 0), "12345");
  assert.equal(formatAmount(1, 18), "0.000000000000000001");
});

test("formatAmount accepts bigint", () => {
  assert.equal(formatAmount(1n, 9), "0.000000001");
  assert.equal(formatAmount(1_000_000_000n, 9), "1.000000000");
  assert.equal(
    formatAmount(123456789012345678901234567890n, 9),
    "123456789012345678901.234567890",
  );
});

test("formatAmount rejects invalid amounts", () => {
  for (const bad of [-1, 1.5, NaN, Infinity, "1", true, null, undefined, 2 ** 53, -1n]) {
    assert.throws(() => formatAmount(bad, 6), IntentError);
  }
});

test("formatAmount rejects invalid decimals", () => {
  for (const bad of [-1, 19, 1.5, NaN, Infinity, "6", true, null, undefined]) {
    assert.throws(() => formatAmount(1, bad), IntentError);
  }
});

test("approvalText keeps the integer minor units", () => {
  const intent = {
    type: "charge_intent",
    version: "1",
    charge_id: "charge-1",
    mandate_ref: "sha256:" + "0".repeat(64),
    payee: "vendor-1",
    amount: 1,
    asset: "ATTO",
    at: "2026-11-23T08:00:00Z",
    settlement_ref: null,
    scope: null,
  };
  const text = approvalText("sha256:" + "a".repeat(64), intent, "2026-11-23T09:00:00Z");
  assert.match(text, /pay 1 ATTO to vendor-1/);
});
