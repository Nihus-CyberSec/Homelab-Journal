# Splunk Project 2: Detecting an SSH Brute-Force Attack on Linux


**Date:** December 29, 2026

**Tools:** Splunk Enterprise, Splunk Universal Forwarder, Kali Linux (Hydra), Ubuntu Server, fail2ban

**Category:** Log forwarding, detection engineering, alerting

## Overview

This project simulates an SSH brute-force attack against an Ubuntu server and builds a Splunk detection for it end to end: forwarding Linux auth logs into Splunk, generating the attack with Hydra, hunting it with SPL, and turning the hunt into a scheduled alert that fires automatically. It also validates that fail2ban's ban prevented the attacker from ever authenticating.


**Lab layout:**
- Kali Linux (attacker) — `192.168.0.117`
- Ubuntu Server (target, running fail2ban) — `192.168.0.168`
- Windows host running Splunk Enterprise — `192.168.0.142`

## Step 1: Forward Ubuntu's Auth Logs to Splunk

Splunk only sees what is sent to it, so the receiving side was configured first:

- Enabled a receiving port (`9997`) in Splunk Web under Settings → Forwarding and receiving.
- Created a dedicated index, `ubuntu`, to keep Linux data separate from the Windows/Sysmon index used in Project 1.
- Opened port 9997 inbound on the Windows firewall, scoped to the local subnet.
- Verified network reachability from Ubuntu with `nc -zv 192.168.0.142 9997` before installing anything, to isolate network issues from forwarder issues.

![Network connectivity test](images/01-network-connectivity-test.png)

*Confirms the Ubuntu VM can reach the Splunk receiving port over the local network before the forwarder is even installed.*

Installed the Splunk Universal Forwarder on Ubuntu (`.deb` package), added the `splunkfwd` service account to the `adm` group so it could read `/var/log/auth.log`, then pointed it at the receiving indexer and told it which file to monitor:

```bash
sudo /opt/splunkforwarder/bin/splunk add forward-server 192.168.0.142:9997
sudo /opt/splunkforwarder/bin/splunk add monitor /var/log/auth.log -index ubuntu -sourcetype linux_secure
```

## Step 2: Generate the Attack

With forwarding confirmed, the attack was run from Kali:

```bash
hydra -l nihus-ubuntu -P /usr/share/wordlists/rockyou.txt -t 4 ssh://192.168.0.168
```

fail2ban was already active on Ubuntu and banned the attacking IP after enough failed attempts within its detection window.

![fail2ban status and host IP](images/02-fail2ban-status-and-hostname.png)

*fail2ban shows 1 currently banned IP (192.168.0.117) after the run, confirming the prevention layer engaged.*

![Hydra attack launch from Kali](images/03-hydra-attack-launch.png)

*Hydra running against the Ubuntu SSH service at 4 tasks in parallel, interrupted manually once enough attempts had been logged.*

## Step 3: Hunt the Attack in Splunk

Verified the raw logs were arriving and that fields were being parsed:

![Splunk events with raw fields](images/05-splunk-events-raw-fields.png)

*Raw auth.log events for repeated "Failed password" attempts against user nihus-ubuntu from 192.168.0.117, with Splunk's default fields populated in Verbose Mode.*

Since Splunk doesn't natively extract `user` and `src_ip` from Linux auth logs, both were pulled out manually with `rex`:

```spl
index=ubuntu sourcetype=linux_secure "Failed password"
| rex "Failed password for (invalid user )?(?<user>\S+) from (?<src_ip>\S+)"
| stats count min(_time) as first_seen max(_time) as last_seen by src_ip, user
| convert ctime(first_seen) ctime(last_seen)
```

![Splunk stats: 20 failed logins](images/04-splunk-stats-20-failed-logins.png)

*First full attack run: 20 failed password attempts from 192.168.0.117 against nihus-ubuntu, all within about 15 seconds — classic brute-force velocity.*

To rule out a successful breach, the same source/user was checked against successful logins:

```spl
index=ubuntu sourcetype=linux_secure "Accepted" "192.168.0.117"
```

![No successful login, run 1](images/06-no-successful-login-check-1.png)

*Zero results for an "Accepted" login from the attacking IP — no evidence the attacker authenticated.*

fail2ban's own log was then forwarded into the same index (`sourcetype=fail2ban`) so the attack and the automated response could be viewed together on one timeline:

```spl
index=ubuntu ((sourcetype=linux_secure "Failed password") OR (sourcetype=fail2ban ("Ban" OR "Found"))) "192.168.0.117"
| table _time sourcetype _raw
| sort 0 _time
```

![Combined attack and response timeline](images/07-attack-timeline-failures-and-ban.png)

*44 interleaved events: linux_secure "Failed password" entries followed by fail2ban.filter "Found" entries logging each failure, building toward the ban — attack and defense shown on one timeline.*

## Step 4: Build a Scheduled Detection

The manual hunt was converted into a saved alert so Splunk checks for the pattern automatically rather than requiring a person to run the search:

```spl
index=ubuntu sourcetype=linux_secure "Failed password"
| rex "Failed password for (invalid user )?(?<user>\S+) from (?<src_ip>\S+)"
| stats count by src_ip, user
| where count >= 5
```


**Alert configuration:**
- Type: Scheduled, cron `*/5 * * * *` (every 5 minutes)
- Time range: relative, last 10 minutes (buffer against scheduling lag)
- Trigger: Number of Results > 0, Once per run
- Action: Add to Triggered Alerts, Severity High

![Initial alert configuration](images/09-alert-config-initial.png)

*Saved alert "SSH Brute Force Detected" running the >=5-failures search on a 5-minute cron schedule.*

### Validation

The attack was re-run twice, five minutes apart, to confirm the alert fires on fresh activity rather than only on the original run:

![Triggered alerts list](images/08-triggered-alerts-list.png)

*Two separate "SSH Brute Force Detected" alerts, High severity, fired roughly 5 minutes apart — confirming the scheduled detection works on repeat attacks, not just the first one.*

![Re-run: 51 failed logins total](images/11-rerun-51-failed-logins.png)

*Cumulative stats after both Hydra runs: 51 total failed attempts from 192.168.0.117 against nihus-ubuntu across the full 24-hour window.*

![No successful login, run 2](images/12-no-successful-login-check-2.png)

*Second check confirms zero successful logins from the attacker across the entire test — the ban held both times.*

### A detail worth noting

The alert initially used a 24-hour search window rather than a tight rolling window matching the 5-minute schedule. That still caught both attacks, but a 24-hour window would have kept re-alerting on the *same* old attack every 5 minutes for a full day — not useful for a real detection. The fix is a short, overlapping relative window (`Last 10 minutes` to `now`) that matches the cron cadence: narrow enough to only catch new activity, wide enough not to miss a run due to indexing or scheduling delay. This is a common first mistake with scheduled Splunk alerts and worth calling out.

## Findings

- **No breach:** across both attack runs and 51 total failed attempts, there is no `Accepted` login from the attacking IP. fail2ban's ban prevented a successful compromise.
- **Detection works end to end:** the same `rex`-based extraction used for manual hunting powers an automated alert that fires within one 5-minute cycle of a fresh attack.
- **Defense in depth, observed directly:** fail2ban (prevention) and Splunk (detection/alerting) were shown acting on the same event stream, each confirmed independently — auth.log for the attack and login outcome, fail2ban.log for the ban decision.

## Indicators

| Type | Value |
|---|---|
| Attacker IP | 192.168.0.117 |
| Target user | nihus-ubuntu |
| Target host | 192.168.0.168 |
| Total failed attempts (both runs) | 51 |
| Successful logins from attacker | 0 |
