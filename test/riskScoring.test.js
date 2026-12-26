const test = require("node:test");
const assert = require("node:assert/strict");

const {
  scoreAlert,
  scoreAlerts,
  getRiskLevel,
} = require("../riskScoring");

test("scores a brute-force alert", () => {
  const result = scoreAlert({
    type: "brute-force",
    level: "ALERT",
    user: "alice",
  });

  assert.equal(result.riskScore, 25);
  assert.equal(result.riskLevel, "Medium");
  assert.equal(result.user, "alice");
  assert.equal(result.riskFactors.length, 1);
});

test("classifies a successful login after failures as critical risk", () => {
  const result = scoreAlert({
    type: "success-after-failures",
    level: "CRITICAL",
  });

  assert.equal(result.riskScore, 75);
  assert.equal(result.riskLevel, "Critical");
});

test("classifies privileged-account attacks as high risk", () => {
  const result = scoreAlert({
    type: "privileged-account-attack",
  });

  assert.equal(result.riskScore, 60);
  assert.equal(result.riskLevel, "High");
});

test("handles unknown alert types safely", () => {
  const result = scoreAlert({
    type: "unknown-detection",
  });

  assert.equal(result.riskScore, 0);
  assert.equal(result.riskLevel, "Low");
  assert.equal(result.riskFactors.length, 1);
});

test("scores multiple alerts independently", () => {
  const results = scoreAlerts([
    { type: "brute-force" },
    { type: "account-enumeration" },
  ]);

  assert.equal(results.length, 2);
  assert.equal(results[0].riskScore, 25);
  assert.equal(results[1].riskScore, 20);
});

test("uses the correct risk-level boundaries", () => {
  assert.equal(getRiskLevel(0), "Low");
  assert.equal(getRiskLevel(19), "Low");
  assert.equal(getRiskLevel(20), "Medium");
  assert.equal(getRiskLevel(39), "Medium");
  assert.equal(getRiskLevel(40), "High");
  assert.equal(getRiskLevel(69), "High");
  assert.equal(getRiskLevel(70), "Critical");
  assert.equal(getRiskLevel(100), "Critical");
});
