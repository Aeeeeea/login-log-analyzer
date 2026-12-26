const test = require("node:test");
const assert = require("node:assert/strict");
const { analyze, isPrivateIPv4, parseLogLine } = require("../detector");

test("detects brute force within the configured time window", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_FAIL alex",
    "09:02 203.0.113.10 LOGIN_FAIL alex",
    "09:04 203.0.113.10 LOGIN_FAIL alex",
  ]);
  assert.equal(result.alerts[0].type, "brute-force");
});

test("does not combine failures outside the time window", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_FAIL alex",
    "09:02 203.0.113.10 LOGIN_FAIL alex",
    "09:20 203.0.113.10 LOGIN_FAIL alex",
  ]);
  assert.equal(result.alerts.length, 0);
});

test("detects a successful login after repeated failures", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_FAIL alex",
    "09:01 203.0.113.10 LOGIN_FAIL alex",
    "09:02 203.0.113.10 LOGIN_FAIL alex",
    "09:03 203.0.113.10 LOGIN_OK alex",
  ]);
  assert.ok(result.alerts.some((alert) => alert.type === "success-after-failures" && alert.level === "CRITICAL"));
});

test("detects password spraying across different usernames", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_FAIL alex",
    "09:01 203.0.113.10 LOGIN_FAIL sam",
    "09:02 203.0.113.10 LOGIN_FAIL maya",
  ]);
  assert.ok(result.alerts.some((alert) => alert.type === "password-spraying"));
});

test("reports malformed entries without crashing", () => {
  const result = analyze(["not a valid record", "25:70 999.1.1.1 LOGIN_FAIL user"]);
  assert.equal(result.invalidLines.length, 2);
});

test("classifies common private IPv4 ranges", () => {
  assert.equal(isPrivateIPv4("10.0.0.1"), true);
  assert.equal(isPrivateIPv4("172.20.1.2"), true);
  assert.equal(isPrivateIPv4("192.168.1.2"), true);
  assert.equal(isPrivateIPv4("8.8.8.8"), false);
});

test("parses a valid record", () => {
  assert.equal(parseLogLine("09:30 192.168.1.5 LOGIN_OK user1").record.event, "LOGIN_OK");
});
test("detects distributed brute force from multiple IP addresses", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_FAIL admin",
    "09:01 203.0.113.11 LOGIN_FAIL admin",
    "09:02 203.0.113.12 LOGIN_FAIL admin",
  ]);

  assert.ok(
    result.alerts.some(
      (alert) => alert.type === "distributed-brute-force"
    )
  );
});

test("does not detect distributed brute force from only one IP", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_FAIL admin",
    "09:01 203.0.113.10 LOGIN_FAIL admin",
    "09:02 203.0.113.10 LOGIN_FAIL admin",
  ]);

  assert.equal(
    result.alerts.some(
      (alert) => alert.type === "distributed-brute-force"
    ),
    false
  );
});

test("does not combine distributed attempts outside the time window", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_FAIL admin",
    "09:02 203.0.113.11 LOGIN_FAIL admin",
    "09:20 203.0.113.12 LOGIN_FAIL admin",
  ]);

  assert.equal(
    result.alerts.some(
      (alert) => alert.type === "distributed-brute-force"
    ),
    false
  );
});
test("detects account enumeration", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_FAIL alex USER_NOT_FOUND",
    "09:01 203.0.113.10 LOGIN_FAIL sam USER_NOT_FOUND",
    "09:02 203.0.113.10 LOGIN_FAIL maya USER_NOT_FOUND",
  ]);

  assert.ok(
    result.alerts.some(
      (alert) => alert.type === "account-enumeration"
    )
  );
});

test("does not classify invalid passwords as account enumeration", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_FAIL alex INVALID_PASSWORD",
    "09:01 203.0.113.10 LOGIN_FAIL sam INVALID_PASSWORD",
    "09:02 203.0.113.10 LOGIN_FAIL maya INVALID_PASSWORD",
  ]);

  assert.equal(
    result.alerts.some(
      (alert) => alert.type === "account-enumeration"
    ),
    false
  );
});

test("does not combine account enumeration attempts outside the time window", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_FAIL alex USER_NOT_FOUND",
    "09:02 203.0.113.10 LOGIN_FAIL sam USER_NOT_FOUND",
    "09:20 203.0.113.10 LOGIN_FAIL maya USER_NOT_FOUND",
  ]);

  assert.equal(
    result.alerts.some(
      (alert) => alert.type === "account-enumeration"
    ),
    false
  );
});
test("detects attacks against privileged accounts", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_FAIL admin",
    "09:01 203.0.113.10 LOGIN_FAIL admin",
    "09:02 203.0.113.10 LOGIN_FAIL admin",
  ]);

  assert.ok(
    result.alerts.some(
      (alert) =>
        alert.type === "privileged-account-attack" &&
        alert.level === "ALERT"
    )
  );
});

test("does not classify ordinary accounts as privileged", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_FAIL alex",
    "09:01 203.0.113.10 LOGIN_FAIL alex",
    "09:02 203.0.113.10 LOGIN_FAIL alex",
  ]);

  assert.equal(
    result.alerts.some(
      (alert) => alert.type === "privileged-account-attack"
    ),
    false
  );
});

test("supports custom privileged account configuration", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_FAIL securityadmin",
    "09:01 203.0.113.10 LOGIN_FAIL securityadmin",
    "09:02 203.0.113.10 LOGIN_FAIL securityadmin",
  ], {
    privilegedAccounts: ["securityadmin"],
  });

  assert.ok(
    result.alerts.some(
      (alert) => alert.type === "privileged-account-attack"
    )
  );
});
test("detects successful login outside working hours", () => {
  const result = analyze([
    "02:00 203.0.113.10 LOGIN_OK alex",
  ]);

  assert.ok(
    result.alerts.some(
      (alert) =>
        alert.type === "off-hours-login" &&
        alert.riskScore === 20
    )
  );
});

test("does not detect successful login during working hours", () => {
  const result = analyze([
    "12:00 203.0.113.10 LOGIN_OK alex",
  ]);

  assert.equal(
    result.alerts.some(
      (alert) => alert.type === "off-hours-login"
    ),
    false
  );
});

test("detects successful login at the end of working hours", () => {
  const result = analyze([
    "18:00 203.0.113.10 LOGIN_OK alex",
  ]);

  assert.ok(
    result.alerts.some(
      (alert) => alert.type === "off-hours-login"
    )
  );
});

test("supports custom working hours configuration", () => {
  const result = analyze([
    "07:00 203.0.113.10 LOGIN_OK alex",
  ], {
    workingHoursStart: 6,
    workingHoursEnd: 22,
  });

  assert.equal(
    result.alerts.some(
      (alert) => alert.type === "off-hours-login"
    ),
    false
  );
});
test("detects successful login from a new source IP", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_OK alex",
    "09:10 198.51.100.25 LOGIN_OK alex",
  ]);

  assert.ok(
    result.alerts.some(
      (alert) =>
        alert.type === "new-source-ip-login" &&
        alert.riskScore === 30
    )
  );
});

test("does not detect a repeated login from the same IP", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_OK alex",
    "09:10 203.0.113.10 LOGIN_OK alex",
  ]);

  assert.equal(
    result.alerts.some(
      (alert) => alert.type === "new-source-ip-login"
    ),
    false
  );
});

test("tracks source IP addresses separately for each account", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_OK alex",
    "09:10 198.51.100.25 LOGIN_OK sam",
  ]);

  assert.equal(
    result.alerts.some(
      (alert) => alert.type === "new-source-ip-login"
    ),
    false
  );
});

test("does not repeatedly alert for the same new source IP", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_OK alex",
    "09:10 198.51.100.25 LOGIN_OK alex",
    "09:15 198.51.100.25 LOGIN_OK alex",
  ]);

  assert.equal(
    result.alerts.filter(
      (alert) => alert.type === "new-source-ip-login"
    ).length,
    1
  );
});
test("rejects an invalid hour", () => {
  const result = analyze([
    "25:00 203.0.113.10 LOGIN_OK alex",
  ]);

  assert.equal(result.invalidLines.length, 1);
});

test("rejects an invalid minute", () => {
  const result = analyze([
    "09:75 203.0.113.10 LOGIN_OK alex",
  ]);

  assert.equal(result.invalidLines.length, 1);
});

test("rejects an IPv4 address with an octet above 255", () => {
  const result = analyze([
    "09:00 203.0.113.999 LOGIN_OK alex",
  ]);

  assert.equal(result.invalidLines.length, 1);
});

test("handles extremely long malformed input without crashing", () => {
  const result = analyze([
    "A".repeat(100000),
  ]);

  assert.equal(result.invalidLines.length, 1);
  assert.equal(result.alerts.length, 0);
});
test("ignores empty log lines", () => {
  const result = analyze([
    "",
    "   ",
    "\t",
  ]);

  assert.equal(result.invalidLines.length, 0);
  assert.equal(result.alerts.length, 0);
});

test("handles null and undefined log entries safely", () => {
  const result = analyze([
    null,
    undefined,
  ]);

  assert.equal(result.invalidLines.length, 0);
  assert.equal(result.alerts.length, 0);
});
test("rejects log entries with unexpected extra fields", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_OK alex EXTRA_DATA",
  ]);

  assert.equal(result.invalidLines.length, 1);
  assert.equal(result.alerts.length, 0);
});

test("rejects invalid authentication result labels", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_FAIL alex SUCCESS",
  ]);

  assert.equal(result.invalidLines.length, 1);
  assert.equal(result.alerts.length, 0);
});
test("rejects usernames containing spaces", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_OK alex smith",
  ]);

  assert.equal(result.invalidLines.length, 1);
});

test("rejects usernames containing shell metacharacters", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_OK alex;whoami",
  ]);

  assert.equal(result.invalidLines.length, 1);
});

test("accepts usernames containing permitted special characters", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_OK alex.smith_01@example-test",
  ]);

  assert.equal(result.invalidLines.length, 0);
});
test("rejects IPv4 addresses with missing octets", () => {
  const result = analyze([
    "09:00 203.0.113 LOGIN_OK alex",
  ]);

  assert.equal(result.invalidLines.length, 1);
});

test("rejects IPv4 addresses with too many octets", () => {
  const result = analyze([
    "09:00 203.0.113.10.20 LOGIN_OK alex",
  ]);

  assert.equal(result.invalidLines.length, 1);
});

test("accepts IPv4 address boundary values", () => {
  const result = analyze([
    "09:00 0.0.0.0 LOGIN_OK alex",
    "09:10 255.255.255.255 LOGIN_OK sam",
  ]);

  assert.equal(result.invalidLines.length, 0);
});

test("rejects IPv4 octets containing non-numeric characters", () => {
  const result = analyze([
    "09:00 203.0.abc.10 LOGIN_OK alex",
  ]);

  assert.equal(result.invalidLines.length, 1);
});
test("detects brute force at exactly the five-minute boundary", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_FAIL alex",
    "09:02 203.0.113.10 LOGIN_FAIL alex",
    "09:05 203.0.113.10 LOGIN_FAIL alex",
  ]);

  assert.ok(
    result.alerts.some(
      (alert) => alert.type === "brute-force"
    )
  );
});

test("does not detect brute force when attempts exceed the five-minute window", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_FAIL alex",
    "09:02 203.0.113.10 LOGIN_FAIL alex",
    "09:06 203.0.113.10 LOGIN_FAIL alex",
  ]);

  assert.equal(
    result.alerts.some(
      (alert) => alert.type === "brute-force"
    ),
    false
  );
});
test("handles out-of-order log timestamps without crashing", () => {
  const result = analyze([
    "09:05 203.0.113.10 LOGIN_FAIL alex",
    "09:01 203.0.113.10 LOGIN_FAIL alex",
    "09:03 203.0.113.10 LOGIN_FAIL alex",
  ]);

  assert.equal(result.invalidLines.length, 0);
  assert.ok(Array.isArray(result.alerts));
});
test("handles duplicate log entries without crashing", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_FAIL alex",
    "09:00 203.0.113.10 LOGIN_FAIL alex",
    "09:00 203.0.113.10 LOGIN_FAIL alex",
  ]);

  assert.equal(result.invalidLines.length, 0);
  assert.ok(Array.isArray(result.alerts));
});
test("handles very long valid usernames safely", () => {
  const username = "a".repeat(200);

  const result = analyze([
    `09:00 203.0.113.10 LOGIN_OK ${username}`,
  ]);

  assert.equal(result.invalidLines.length, 0);
  assert.ok(Array.isArray(result.alerts));
});

test("handles usernames containing repeated punctuation", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_OK ...alex___",
  ]);

  assert.equal(result.invalidLines.length, 0);
});

test("rejects usernames containing newline characters", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_OK alex\nLOGIN_OK admin",
  ]);

  assert.equal(result.invalidLines.length, 1);
});
test("rejects HTML injection in usernames", () => {
  const result = analyze([
    "09:00 203.0.113.10 LOGIN_OK <script>alert(1)</script>",
  ]);

  assert.equal(result.invalidLines.length, 1);
  assert.equal(result.alerts.length, 0);
});
test("alerts again for a later, separate attack", () => {
  const fail = (t) => `${t} 203.0.113.10 LOGIN_FAIL alex`;
  const result = analyze(["09:00", "09:01", "09:02", "15:00", "15:01", "15:02"].map(fail));
  assert.equal(result.alerts.filter((a) => a.type === "brute-force").length, 2);
});
test("detects brute force when log lines are out of order", () => {
  const result = analyze([
    "09:05 203.0.113.10 LOGIN_FAIL alex",
    "09:01 203.0.113.10 LOGIN_FAIL alex",
    "09:03 203.0.113.10 LOGIN_FAIL alex",
  ]);
  assert.ok(result.alerts.some((a) => a.type === "brute-force"));
});
test("detects a low and slow attack", () => {
  const result = analyze(["09:00", "09:10", "09:20", "09:30", "09:40"]
    .map((t) => `${t} 203.0.113.10 LOGIN_FAIL alex`));
  assert.ok(result.alerts.some((a) => a.type === "low-and-slow"));
});
test("reads Linux SSH log lines", () => {
  const line = (m) => `Dec 27 09:0${m}:11 server sshd[1234]: Failed password for admin from 203.0.113.45 port 51122 ssh2`;
  const result = analyze([0, 1, 2].map(line));
  assert.equal(result.invalidLines.length, 0);
  assert.ok(result.alerts.some((a) => a.type === "brute-force"));
});
test("parses a dated authentication log record", () => {
  const result = parseLogLine(
    "2026-12-27T23:58 203.0.113.10 LOGIN_FAIL alex"
  );

  assert.equal(result.error, undefined);
  assert.equal(result.record.time, "23:58");
  assert.equal(result.record.date, "2026-12-27");
  assert.equal(result.record.event, "LOGIN_FAIL");
});

test("rejects an invalid calendar date", () => {
  const result = parseLogLine(
    "2026-02-30T09:00 203.0.113.10 LOGIN_FAIL alex"
  );

  assert.ok(result.error);
});

test("rejects an invalid dated timestamp", () => {
  const result = parseLogLine(
    "2026-12-27T25:00 203.0.113.10 LOGIN_FAIL alex"
  );

  assert.ok(result.error);
});
test("rejects mixed dated and undated records", () => {
  const result = analyze([
    "2026-12-27T23:58 203.0.113.10 LOGIN_FAIL alex",
    "00:02 203.0.113.10 LOGIN_FAIL alex",
  ]);

  assert.equal(result.invalidLines.length, 1);
  assert.equal(result.alerts.length, 0);
});
test("detects brute force across midnight in dated logs", () => {
  const result = analyze([
    "2026-12-27T23:58 203.0.113.10 LOGIN_FAIL alex",
    "2026-12-28T00:00 203.0.113.10 LOGIN_FAIL alex",
    "2026-12-28T00:02 203.0.113.10 LOGIN_FAIL alex",
  ]);

  assert.ok(
    result.alerts.some((alert) => alert.type === "brute-force")
  );
});