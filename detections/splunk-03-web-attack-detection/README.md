# Splunk Project 3: Web Attack Detection and SOC Dashboard

**Date:** 30 December 2026 · **SIEM:** Splunk Enterprise 10.9 · **Environment:** personal homelab

## Summary
I attacked my own Apache server from Kali, detected the activity in Splunk, built a scheduled alert, and combined this with my Windows and SSH detections in one dashboard.

| Role | System |
|---|---|
| Attacker | Kali, 192.168.0.117 |
| Target | Ubuntu (Apache 2.4.58), 192.168.0.168 |
| SIEM | Splunk on Windows, Universal Forwarder on Ubuntu (`index=web`) |

## 1. Log ingestion
![First web event in Splunk](images/01-log-ingestion.png)

*A test request from Kali arrives in `index=web` with status 200, confirming the forwarder works.*

## 2. Attack simulation
![Gobuster run](images/02-gobuster.png)

*Gobuster tries 4,613 paths and finds `index.html` plus several forbidden resources.*

![Nikto scan](images/03-nikto.png)

*Nikto sends 8,083 requests and reports an outdated Apache version and missing security headers.*

![Manual payloads](images/04-manual-payloads.png)

*Manual SQL injection, XSS and path traversal attempts. The server answers 404, 404 and 400.*

## 3. Investigation
![Status code counts](images/05-status-codes.png)

*404 responses dominate (6,937 of 7,135 events in this window), a typical scanning pattern.*

![User agent counts](images/06-user-agents.png)

*Nikto rotated browser-like user agents, so matching on tool names is unreliable. The first row is a Shellshock probe (CVE-2014-6271).*

## 4. Detections

### Web scanning
```
index=web sourcetype=access_combined
| bin _time span=5m
| stats count as total, count(eval(status=404)) as not_found, dc(uri) as unique_uris, dc(useragent) as user_agents by _time clientip
| where not_found>50
```
![Scanning detection results](images/07-scan-detection.png)

*Behaviour-based detection flags Kali in two 5-minute windows, whatever user agent it claims.*

### Attack payloads
```
index=web sourcetype=access_combined
| eval decoded=lower(urldecode(uri))
| eval attack=case(match(useragent,"\(\)\s*\{"),"Shellshock", match(decoded,"'\s*or\s|union\s+select"),"SQL Injection", match(decoded,"<script"),"XSS", match(decoded,"\.\./|/etc/passwd"),"Path Traversal")
| where isnotnull(attack)
| stats count values(status) as status by clientip attack
```
![Payload detection results](images/08-payload-detection.png)

*576 matching requests: 271 XSS, 243 path traversal, 61 Shellshock and 1 SQL injection.*

## 5. Triage
![Shellshock requests](images/09-shellshock-triage.png)

*Shellshock probes mostly target CGI scripts. The visible 200 responses are for `/`, and the other visible rows are 404.*

![XSS requests that returned 200](images/10-xss-triage.png)

*Two XSS requests returned 200. Both have the same response size, consistent with the default page ignoring the query string.*

**Verdict:** true positive attack activity (authorised lab test). I found no evidence of successful exploitation. In production I would confirm this with server-side checks, then block the source and patch Apache.

## 6. Alerting
`Web Scanning Detected`: cron `*/5 * * * *`, last 10 minutes, triggers when results are greater than 0.

![Triggered alert](images/11-alert-triggered.png)

*The alert fired at 13:25 after a repeat Gobuster run.*

## 7. SOC dashboard
![SOC Overview dashboard](images/12-soc-dashboard.png)

*One view of web traffic, web attack types, SSH failed logins, encoded PowerShell and top web attackers.*

## MITRE ATT&CK mapping
- T1595.002: Active Scanning, Vulnerability Scanning
- T1595.003: Active Scanning, Wordlist Scanning
- T1190: Exploit Public-Facing Application (attempted)

## Limitations
- Access logs do not record POST bodies, so payloads sent there are missed. **Proposed fix (not yet implemented):** enable ModSecurity with the OWASP Core Rule Set on Apache, turn on audit logging of request bodies, and forward the audit log to Splunk. Passwords and other sensitive fields should be masked before indexing.
- The payload patterns are simple and can be evaded or cause false positives.
- The threshold of 50 is tuned for a quiet lab and needs a baseline in production.

## Lessons learned
- Detect behaviour as well as signatures.
- Check headers such as the user agent, not only the URL.
- A 200 response does not by itself mean an attack succeeded.
