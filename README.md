# Login Log Analyzer

Finds suspicious activity in authentication logs.
Runs in the terminal or the browser, with no dependencies.

## Run
    npm start
    npm test
Or open `index.html` in a browser.

## Log format
    HH:MM IP EVENT USER [REASON]
EVENT: LOGIN_OK or LOGIN_FAIL
REASON (optional): USER_NOT_FOUND or INVALID_PASSWORD

## Supported formats
- Simple format: `HH:MM IP EVENT USER`
- Linux SSH password and public key login lines (tested with sample data)

## Detection rules
| Rule | Condition | Level |
|---|---|---|
| Brute force | 3 failures, same user and IP, within 5 min | ALERT |
| Password spraying | 1 IP, 3 usernames, within 5 min | ALERT |
| Distributed brute force | 3 IPs, 1 account, within 5 min | ALERT |
| Account enumeration | 1 IP, 3 unknown usernames, within 5 min | ALERT |
| Privileged account attack | 3 failures on an admin account from 1 IP | ALERT |
| Success after failures | Login succeeds after 3 recent failures | CRITICAL |
| Off-hours login | Success before 08:00 or from 18:00 | ALERT |
| New source IP | Success from an IP not seen before for that account | ALERT |

## Example detection output
| Detection | Severity | Risk |
|---|---|---|
| Brute force | HIGH | Suspicious |
| Password spraying | HIGH | Suspicious |
| Success after failures | CRITICAL | High risk |
| Off-hours login | MEDIUM | Requires review |

## Testing
Run the automated test suite:

    npm test

Tests cover:
- Authentication attack detection
- Detection time windows
- Out-of-order log records
- Invalid log entries
- IP address classification
- Risk scoring
- Detection integration

## Why I chose these settings
One failed login is often just a typing mistake, so the tool
waits for 3 failures. Attackers often try many times quickly,
so it only counts failures within 5 minutes. Very slow attackers can still avoid it.

## A bug I found and fixed
If the same IP address attacked an account again hours later,
no new alert appeared. I wrote a test that failed (1 alert
instead of 2). I fixed it so repeat alerts are only hidden
within the 5-minute window.

## Limitations
- Logs have no date or timezone, so midnight is not handled.
- A long attack can raise the same alert again.
- Risk scores are fixed values I have not calibrated on real data.
- This is a learning project, not a production SIEM.