# Log Detective 2.0

A beginner-friendly authentication log analyzer built with Node.js and vanilla JavaScript. It demonstrates foundational SOC analyst workflows: parsing authentication events, identifying suspicious patterns, classifying IP address scope, and reporting malformed records.

**No dependencies required.** The browser interface analyzes selected files locally; it does not upload log contents to a server.

## Features

- Brute-force detection: configurable number of failed logins for one account from one IP within a time window.
- Password-spraying detection: one IP attempting multiple distinct usernames within a time window.
- Suspicious success detection: a successful login after the configured number of recent failures for the same account and IP.
- Private IPv4 classification for RFC1918 ranges (`10/8`, `172.16/12`, `192.168/16`).
- Input validation and malformed-line reporting.
- Command-line and browser interfaces.
- Automated tests using Node.js's built-in test runner.

## Requirements

- Node.js 18 or newer (Node.js 20+ recommended)
- A modern browser for the web interface

## Quick start

```bash
git clone https://github.com/YOUR-USERNAME/log-detective.git
cd log-detective
npm test
npm start
```

Analyze a different file:

```bash
node index.js path/to/authentication.log
```

## Browser interface

Open `index.html` in a browser. Upload a `.txt` or `.log` file, or serve the folder locally if you want to use **Load sample logs**:

```bash
python3 -m http.server 8000
```

Then visit `http://localhost:8000`.

## Log format

One event per line:

```text
HH:MM IP_ADDRESS EVENT USERNAME
```

Supported events are `LOGIN_OK` and `LOGIN_FAIL`.

Example:

```text
09:02 203.0.113.45 LOGIN_FAIL admin
09:03 203.0.113.45 LOGIN_FAIL admin
09:04 203.0.113.45 LOGIN_FAIL admin
09:05 203.0.113.45 LOGIN_OK admin
```

## Detection logic

Default settings:

| Detection | Default condition | Severity |
|---|---|---|
| Brute force | 3 failed attempts for the same username and IP within 5 minutes | ALERT |
| Password spraying | 3 distinct usernames receiving failed attempts from one IP within 5 minutes | ALERT |
| Success after failures | Successful login after at least 3 recent failures for the same username and IP within 5 minutes | CRITICAL |

The detection engine can be configured in code:

```js
const result = analyze(lines, {
  windowMinutes: 10,
  bruteForceThreshold: 5,
  passwordSprayThreshold: 4
});
```

## Example investigation workflow

1. Load the authentication log.
2. Review CRITICAL events first.
3. Review ALERT events and identify the source IP and targeted account(s).
4. Check whether the IP is private or public.
5. Validate the event against other evidence before concluding that an incident occurred.

## Project structure

```text
log-detective/
├── detector.js
├── index.js
├── index.html
├── logs.txt
├── package.json
├── README.md
└── test/
    └── detector.test.js
```

## Limitations and responsible use

- The sample logs use documentation/example IP ranges and fictional usernames; they are not real incident evidence.
- The input format contains time but no date or timezone. Midnight rollover and events spanning multiple dates are not correlated.
- The tool analyzes only the supplied authentication events. It does not enrich IPs, query threat-intelligence feeds, or inspect endpoint/network telemetry.
- A detection is an investigative lead, not proof of compromise. False positives are possible.
- This is an educational portfolio project, not a production SIEM or incident-response platform.
- Only analyze logs you are authorized to access.

## Skills demonstrated

JavaScript, Node.js, log parsing, input validation, sliding time windows, authentication monitoring, brute-force detection, password-spraying detection, IP address classification, automated testing, CLI tooling, and browser-based data handling.

## Roadmap

- [ ] Support date + timezone in log records.
- [ ] Add JSON log input.
- [ ] Add exportable investigation reports.
- [ ] Add severity filters and alert search.
- [ ] Add unit tests for midnight rollover and out-of-order events.
- [ ] Add MITRE ATT&CK technique references to detection descriptions.

## License

MIT
