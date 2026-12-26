const RISK_RULES = {
    "new-source-ip-login": {
    score: 30,
    reason: "A successful login originated from a new source IP for this account within the analyzed log data.",
  },
    "off-hours-login": {
    score: 20,
    reason: "A successful login occurred outside configured working hours.",
  },
  "account-enumeration": {
    score: 20,
    reason: "An attacker probed multiple nonexistent usernames.",
  },
  "low-and-slow": {
    score: 25,
    reason: "Failed logins were spread out over a long period.",
  },
  "brute-force": {
    score: 25,
    reason: "Repeated failed login attempts targeted one account.",
  },
  "password-spraying": {
    score: 30,
    reason: "One source attempted authentication against multiple accounts.",
  },
  "distributed-brute-force": {
    score: 35,
    reason: "Multiple source IP addresses targeted the same account.",
  },
  "privileged-account-attack": {
    score: 60,
    reason: "Repeated failed logins targeted a privileged account.",
  },
  "success-after-failures": {
    score: 75,
    reason: "A successful login followed repeated failed attempts.",
  },
};

function getRiskLevel(score) {
  if (score >= 70) return "Critical";
  if (score >= 40) return "High";
  if (score >= 20) return "Medium";
  return "Low";
}

function scoreAlert(alert) {
  const rule = RISK_RULES[alert.type];

  if (!rule) {
    return {
      ...alert,
      riskScore: 0,
      riskLevel: "Low",
      riskFactors: ["No scoring rule exists for this alert type."],
    };
  }

  const riskScore = Math.min(100, Math.max(0, rule.score));

  return {
    ...alert,
    riskScore,
    riskLevel: getRiskLevel(riskScore),
    riskFactors: [rule.reason],
  };
}

function scoreAlerts(alerts) {
  return alerts.map(scoreAlert);
}

const riskScoring = {
  scoreAlert,
  scoreAlerts,
  getRiskLevel,
};

// Node.js support
if (typeof module !== "undefined" && module.exports) {
  module.exports = riskScoring;
}

// Browser support
if (typeof globalThis !== "undefined") {
  globalThis.LogDetectiveRiskScoring = riskScoring;
}
