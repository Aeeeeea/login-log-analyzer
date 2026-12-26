const test = require("node:test");
const assert = require("node:assert/strict");

const { analyze } = require("../detector");

test("analyzer adds risk scores to detected alerts", () => {
  const logs = [
    "09:00 203.0.113.10 LOGIN_FAIL alice INVALID_PASSWORD",
    "09:01 203.0.113.10 LOGIN_FAIL alice INVALID_PASSWORD",
    "09:02 203.0.113.10 LOGIN_FAIL alice INVALID_PASSWORD",
  ];

  const result = analyze(logs);

  assert.equal(result.alerts.length, 1);

  const alert = result.alerts[0];

  assert.equal(alert.type, "brute-force");
  assert.equal(alert.riskScore, 25);
  assert.equal(alert.riskLevel, "Medium");
  assert.ok(Array.isArray(alert.riskFactors));
  assert.equal(alert.riskFactors.length, 1);
});

test("analyzer assigns critical risk after a successful login following failures", () => {
  const logs = [
    "09:00 203.0.113.10 LOGIN_FAIL alice INVALID_PASSWORD",
    "09:01 203.0.113.10 LOGIN_FAIL alice INVALID_PASSWORD",
    "09:02 203.0.113.10 LOGIN_FAIL alice INVALID_PASSWORD",
    "09:03 203.0.113.10 LOGIN_OK alice",
  ];

  const result = analyze(logs);

  const alert = result.alerts.find(
    (item) => item.type === "success-after-failures"
  );

  assert.ok(alert);
  assert.equal(alert.riskScore, 75);
  assert.equal(alert.riskLevel, "Critical");
});
