#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const { analyze, isPrivateIPv4 } = require("./detector");

const filePath = process.argv[2] || path.join(__dirname, "logs.txt");

if (!fs.existsSync(filePath)) {
  console.error(`Error: log file not found: ${filePath}`);
  console.error("Usage: node index.js [path/to/logfile.log]");
  process.exit(1);
}

const lines = fs.readFileSync(filePath, "utf8").split(/\r?\n/);
const result = analyze(lines);

console.log("\n🔍 LOGIN LOG ANALYZER — SECURITY ANALYSIS");
console.log("====================================");
console.log(`File: ${path.basename(filePath)}`);
console.log(`Lines analyzed: ${result.stats.totalLines}`);
console.log(`Invalid lines: ${result.stats.invalidLines}`);
console.log(`Alerts: ${result.stats.alerts}`);
console.log(`Critical: ${result.stats.critical}\n`);

if (result.alerts.length === 0) {
  console.log("No suspicious authentication activity detected.");
} else {
  for (const alert of result.alerts) {
    const source = alert.ip
        ? (isPrivateIPv4(alert.ip) ? "PRIVATE IP" : "PUBLIC IP")
        : "MULTIPLE IPs";
    console.log(`[${alert.level}] ${alert.time} | ${alert.type}`);
    console.log(`  Risk: ${alert.riskLevel} (${alert.riskScore}/100)`);
    console.log(`  ${alert.message}`);
    console.log(`  Risk factors: ${alert.riskFactors.join("; ")}`);
    console.log(`  Source: ${source}\n`);
  }
}

if (result.invalidLines.length) {
  console.log("⚠️  MALFORMED LOG ENTRIES");
  for (const item of result.invalidLines) {
    console.log(`  Line ${item.lineNumber}: ${item.reason}`);
  }
}
