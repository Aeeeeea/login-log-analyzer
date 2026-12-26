const applyRiskScoring =
  typeof module !== "undefined" && module.exports
    ? require("./riskScoring").scoreAlerts
    : globalThis.LogDetectiveRiskScoring.scoreAlerts;
const DEFAULTS = {
  slowWindowMinutes: 60,
  slowThreshold: 5,
  windowMinutes: 5,
  workingHoursStart: 8,
  workingHoursEnd: 18,
  bruteForceThreshold: 3,
  passwordSprayThreshold: 3,
  distributedBruteForceThreshold: 3,
  accountEnumerationThreshold: 3,
  privilegedAccounts: [
  "admin",
  "administrator",
  "root",
  "sysadmin",
  ],
  privilegedAccountThreshold: 3,
};
function fromSshLine(line) {
  const match = line.match(/^.*?(\d{2}:\d{2}):\d{2}\S*\s+\S+\s+sshd(?:-session)?\[\d+\]:\s+(Failed|Accepted) (?:password|publickey) for (invalid user )?(\S+) from (\S+) port \d+ ssh2(?::.*)?$/);
  if (!match) return null;

  const [, time, status, unknown, user, ip] = match;
  const event = status === "Accepted" ? "LOGIN_OK" : "LOGIN_FAIL";
  return `${time} ${ip} ${event} ${user}${unknown ? " USER_NOT_FOUND" : ""}`;
}

function parseLogLine(line, lineNumber = 0) {
  const raw = String(line ?? "").trim();
  const trimmed = fromSshLine(raw) || raw;

  if (!trimmed) return { ignored: true };

  const match = trimmed.match(
    /^(?:(\d{4}-\d{2}-\d{2})T)?(\d{2}):(\d{2})\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(LOGIN_OK|LOGIN_FAIL)\s+([A-Za-z0-9._@-]+)(?:\s+(USER_NOT_FOUND|INVALID_PASSWORD))?$/
  );

  if (!match) {
    return {
      error: {
        lineNumber,
        line: trimmed,
        reason: "Invalid log format",
      },
    };
  }

  const [, date, hourText, minuteText, ip, event, user, reason] = match;

  const hour = Number(hourText);
  const minute = Number(minuteText);
  const octets = ip.split(".").map(Number);

  if (
    hour > 23 ||
    minute > 59 ||
    octets.some((part) => part > 255)
  ) {
    return {
      error: {
        lineNumber,
        line: trimmed,
        reason: "Invalid time or IPv4 address",
      },
    };
  }

  let timestamp = null;

  if (date) {
    const [year, month, day] = date.split("-").map(Number);

    const dateObject = new Date(
      Date.UTC(year, month - 1, day, hour, minute)
    );

    const validDate =
      dateObject.getUTCFullYear() === year &&
      dateObject.getUTCMonth() === month - 1 &&
      dateObject.getUTCDate() === day;

    if (!validDate) {
      return {
        error: {
          lineNumber,
          line: trimmed,
          reason: "Invalid calendar date",
        },
      };
    }

    timestamp = dateObject.getTime();
  }

  return {
    record: {
      date: date || null,
      timestamp,
      reason: reason || null,
      time: `${hourText}:${minuteText}`,
      minutes: hour * 60 + minute,
      ip,
      event,
      user,
      lineNumber,
    },
  };
}

function isPrivateIPv4(ip) {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;

  return (
    parts[0] === 10 ||
    (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
    (parts[0] === 192 && parts[1] === 168)
  );
}

function analyze(lines, options = {}) {
  const config = { ...DEFAULTS, ...options };
  const alerts = [];
  const invalidLines = [];
  const failuresByAccount = new Map();
  const successfulIPsByAccount = new Map();
  const failuresByIp = new Map();
  const failuresByTargetAccount = new Map();
  const lastAlert = new Map();
  const slowFailures = new Map();
  const unknownUsersByIp = new Map();
  const addAlert = (alert, dedupeKey) => {
    const [hour, minute] = alert.time.split(":").map(Number);
    const now = hour * 60 + minute;
    const last = lastAlert.get(dedupeKey);
    if (last !== undefined && now - last <= config.windowMinutes) return;
    lastAlert.set(dedupeKey, now);
    alerts.push(alert);
  };

  const records = [];
  lines.forEach((line, index) => {
    const parsed = parseLogLine(line, index + 1);
    if (parsed.ignored) return;
    if (parsed.error) {
      invalidLines.push(parsed.error);
      return;
    }
    records.push(parsed.record);
  });

    const hasDatedRecords = records.some(
    (record) => record.timestamp !== null
  );

  const hasUndatedRecords = records.some(
    (record) => record.timestamp === null
  );

  if (hasDatedRecords && hasUndatedRecords) {
    invalidLines.push({
      lineNumber: null,
      line: null,
      reason: "Cannot mix dated and undated log records",
    });

    return {
      alerts: [],
      invalidLines,
      stats: {
        totalLines: lines.length,
        analyzed: records.length,
        alerts: 0,
        invalid: invalidLines.length,
      },
    };
  }

  records.sort((a, b) => {
    if (hasDatedRecords) {
      return a.timestamp - b.timestamp;
    }

    return a.minutes - b.minutes;
  });
records.forEach((record) => {
  record.timeline = hasDatedRecords
    ? record.timestamp / 60000
    : record.minutes;
});

  records.forEach((record) => {

    const accountKey = `${record.ip}|${record.user}`;

    if (record.event === "LOGIN_FAIL") {
      if (record.reason === "USER_NOT_FOUND") {
        const attempts = (unknownUsersByIp.get(record.ip) || [])
          .filter(
            (attempt) =>
              record.timeline >= attempt.time &&
              record.timeline - attempt.time <= config.windowMinutes
          );

        attempts.push({
          time: record.timeline,
          user: record.user,
        });

        unknownUsersByIp.set(record.ip, attempts);

        const targetedUnknownUsers = new Set(
          attempts.map((attempt) => attempt.user)
        );

        if (
          targetedUnknownUsers.size >= config.accountEnumerationThreshold
        ) {
          addAlert(
            {
              level: "ALERT",
              type: "account-enumeration",
              time: record.time,
              ip: record.ip,
              user: null,
              message: `${targetedUnknownUsers.size} nonexistent usernames probed by ${record.ip} within ${config.windowMinutes} minutes`,
            },
            `account-enumeration|${record.ip}`
          );
        }
      }
      const targetAttempts = (failuresByTargetAccount.get(record.user) || [])
        .filter(
          (attempt) =>
            record.timeline >= attempt.time &&
            record.timeline - attempt.time <= config.windowMinutes
        );

      targetAttempts.push({
        time: record.timeline,
        ip: record.ip,
      });

      failuresByTargetAccount.set(record.user, targetAttempts);

      const uniqueSourceIPs = new Set(
        targetAttempts.map((attempt) => attempt.ip)
      );

      if (
        uniqueSourceIPs.size >= config.distributedBruteForceThreshold
      ) {
        addAlert(
          {
            level: "ALERT",
            type: "distributed-brute-force",
            time: record.time,
            ip: null,
            user: record.user,
            message: `${uniqueSourceIPs.size} different IP addresses attempted to access ${record.user} within ${config.windowMinutes} minutes`,
          },
          `distributed-brute-force|${record.user}`
        );
      }
      const accountAttempts = (failuresByAccount.get(accountKey) || [])
        .filter((attempt) => record.timeline >= attempt && record.timeline - attempt <= config.windowMinutes);
      accountAttempts.push(record.timeline);
      failuresByAccount.set(accountKey, accountAttempts);
            const slow = (slowFailures.get(accountKey) || [])
        .filter((time) => record.timeline - time <= config.slowWindowMinutes);
      slow.push(record.timeline);
      slowFailures.set(accountKey, slow);

      if (slow.length === config.slowThreshold &&
          accountAttempts.length < config.bruteForceThreshold) {
        addAlert({
          level: "ALERT",
          type: "low-and-slow",
          time: record.time,
          ip: record.ip,
          user: record.user,
          message: `${slow.length} failed logins for ${record.user} from ${record.ip} spread over ${config.slowWindowMinutes} minutes`,
        }, `low-and-slow|${accountKey}`);
      }

      if (accountAttempts.length === config.bruteForceThreshold) {
        addAlert({
          level: "ALERT",
          type: "brute-force",
          time: record.time,
          ip: record.ip,
          user: record.user,
          message: `${accountAttempts.length} failed logins for ${record.user} from ${record.ip} within ${config.windowMinutes} minutes`,
        }, `brute-force|${accountKey}`);
      }
            
      const privilegedAccounts = new Set(
        config.privilegedAccounts.map((account) => account.toLowerCase())
      );

      const isPrivilegedAccount = privilegedAccounts.has(
        record.user.toLowerCase()
      );

      if (
        isPrivilegedAccount &&
        accountAttempts.length >= config.privilegedAccountThreshold
      ) {
        addAlert(
          {
            level: "ALERT",
            type: "privileged-account-attack",
            time: record.time,
            ip: record.ip,
            user: record.user,
            message: `Repeated failed login attempts against privileged account ${record.user} from ${record.ip}`,
          },
          `privileged-account-attack|${accountKey}`
        );
      }

      if (record.reason !== "USER_NOT_FOUND") {
        const ipAttempts = (failuresByIp.get(record.ip) || [])
          .filter(
            (attempt) =>
              record.timeline >= attempt.time &&
              record.timeline - attempt.time <= config.windowMinutes
          );

        ipAttempts.push({
          time: record.timeline,
          user: record.user,
        });

        failuresByIp.set(record.ip, ipAttempts);

        const targetedUsers = new Set(
          ipAttempts.map((attempt) => attempt.user)
        );

        if (targetedUsers.size >= config.passwordSprayThreshold) {
          addAlert(
            {
              level: "ALERT",
              type: "password-spraying",
              time: record.time,
              ip: record.ip,
              user: null,
              message: `${targetedUsers.size} different usernames targeted by ${record.ip} within ${config.windowMinutes} minutes`,
            },
            `password-spraying|${record.ip}`
          );
        }
      }
    }

    if (record.event === "LOGIN_OK") {
      const knownIPs = successfulIPsByAccount.get(record.user) || new Set();

      if (knownIPs.size > 0 && !knownIPs.has(record.ip)) {
        addAlert(
          {
            level: "ALERT",
            type: "new-source-ip-login",
            time: record.time,
            ip: record.ip,
            user: record.user,
            message: `Successful login for ${record.user} from a new source IP ${record.ip}`,
          },
          `new-source-ip-login|${record.user}|${record.ip}`
        );
      }

      knownIPs.add(record.ip);
      successfulIPsByAccount.set(record.user, knownIPs);
      const loginHour = Math.floor(record.minutes / 60);

      if (
        loginHour < config.workingHoursStart ||
        loginHour >= config.workingHoursEnd
      ) {
        addAlert(
          {
            level: "ALERT",
            type: "off-hours-login",
            time: record.time,
            ip: record.ip,
            user: record.user,
            message: `Successful login for ${record.user} outside normal working hours (${config.workingHoursStart}:00-${config.workingHoursEnd}:00)`,
          },
          `off-hours-login|${accountKey}|${record.time}`
        );
      }
      const recentFailures = (failuresByAccount.get(accountKey) || [])
        .filter((attempt) => record.timeline >= attempt && record.timeline - attempt <= config.windowMinutes);

      if (recentFailures.length >= config.bruteForceThreshold) {
        addAlert({
          level: "CRITICAL",
          type: "success-after-failures",
          time: record.time,
          ip: record.ip,
          user: record.user,
          message: `${record.user} successfully logged in after ${recentFailures.length} recent failures from ${record.ip}`,
        }, `success-after-failures|${accountKey}`);
      }

      failuresByAccount.set(accountKey, []);
        slowFailures.set(accountKey, []);
    }
  });

  const scoredAlerts = applyRiskScoring(alerts);

  return {
    alerts: scoredAlerts,
    invalidLines,
    stats: {
      totalLines: lines.length,
      invalidLines: invalidLines.length,
      alerts: scoredAlerts.length,
      critical: scoredAlerts.filter(
        (alert) => alert.level === "CRITICAL"
      ).length,
    },
  };
}

const detectorAPI = {
  analyze,
  parseLogLine,
  isPrivateIPv4,
};

// Node.js support
if (typeof module !== "undefined" && module.exports) {
  module.exports = detectorAPI;
}

// Browser support
if (typeof globalThis !== "undefined") {
  globalThis.LogDetective = detectorAPI;
}
