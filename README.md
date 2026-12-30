# Homelab-Journal

Hands-on SOC analyst portfolio: **15+ alert investigations** (phishing, malware, web attacks, threat intel) plus a home SOC lab with Splunk, Wazuh, Sysmon and fail2ban. **CompTIA Security+ (SY0-701) certified**, preparing for an entry-level SOC analyst role.

**Tools:** Splunk (SPL) · Wazuh · Sysmon · fail2ban · Wireshark · tcpdump · Nmap · Hydra · Gobuster · Nikto · VirusTotal · Hybrid Analysis · urlscan.io · MITRE ATT&CK · LetsDefend

## Skills Demonstrated

- Alert triage and True/False Positive decisions, with the evidence behind each call
- IOC enrichment (file hashes, URLs, IPs, domains) across multiple threat-intel sources
- Proxy, endpoint and email log analysis, mapped to MITRE ATT&CK
- Containment and response decisions, including cases where endpoint telemetry was missing
- SIEM work in Splunk: log ingestion with a Universal Forwarder, SPL searches, scheduled alerts and dashboards
- Detecting SSH brute force, web attacks and suspicious PowerShell, with fail2ban response for SSH
- Clear, evidence-based write-ups with screenshots, timelines, IOCs and recommendations

## SOC Alert Investigations

| Alert | Category | Outcome |
|---|---|---|
| [SOC114 – Malicious Attachment Detected (Phishing)](investigations/soc114-phishing-mail-analysis/SOC114-Malicious-Attachment-Detected-Phishing-Alert.md) | Phishing | True Positive – Excel attachment chained `excel.exe` → `EQNEDT32.EXE` → `network.exe`; host contained, email deleted |
| [SOC141 – Phishing URL Detected](investigations/soc141-phishing-url-analysis/SOC141-Phishing-URL-Detected.md) | Phishing | True Positive – malicious URL confirmed with VirusTotal and Hybrid Analysis; host contained |
| [SOC146 – Phishing Mail (Excel 4.0 Macros)](investigations/soc146-excel-4.0-macro-phishing/SOC146-excel-4.0-macro-phishing.md) | Phishing | True Positive – macro delivery, C2 URLs in proxy logs, `regsvr32` DLL execution; host contained |
| [SOC145 – Ransomware Detected](investigations/soc145-ransomware-detected/SOC145-Ransomware-Detected.md) | Ransomware | True Positive – No proof of C2 contact; host contained |
| [SOC104 – Malware Triage (Invoice.exe)](investigations/soc104-malware-triage/SOC104-Malware-Triage-%28Invoice.exe%29.md) | Malware | True Positive – C2 contact confirmed in proxy logs; host contained |
| [SOC109 – Emotet Malware Detected](investigations/soc109-emotet-malware-detected/SOC109-Emotet-Malware-Detected.md) | Malware | True Positive – C2 contact checked and found not accessed |
| [SOC138 – Suspicious Xls File](investigations/soc138-Detected-Suspicious-Xls-File/soc138-Detected-Suspicious-Xls-File.md) | Malware | True Positive – macro-enabled Excel file with a C2 address; host contained |
| [SOC137 – Malicious File/Script Download Attempt](investigations/soc137-malicious-file-download/SOC137-Malicious-File-Download.md) | Malware | True Positive – Triage of a malicious file/script download attempt |
| [SOC119 – Malicious Executable File Detected (+ related SOC104/EventID 84)](investigations/soc119-malicious-executable-file-detected/SOC119-Malicious-Executable-File-Detected.md) | Proxy / Malware | False Positive – legitimate WinRAR download; a 100/100 Hybrid Analysis score discounted with evidence |
| [SOC105 – Threat Intel URL Request (Bitly Shortlink)](investigations/soc105-bitly-shortlink-fp/SOC105-Threat-Intel-URL-Request.md) | Threat intel | False Positive – shortlink checked with VirusTotal, urlscan.io and Hybrid Analysis |
| [SOC165 – Possible SQL Injection Payload](investigations/soc165-possible-sql-injection-payload-detected/SOC165-SQL-Injection-Investigation.md) | Web attack | SQL injection payload analysis |
| [SOC166 – Reflected XSS](investigations/soc166-reflected-XSS-investigation/SOC166-Reflected-XSS-Investigation.md) | Web attack | JavaScript in a requested URL, analysed as reflected XSS |
| [SOC167–170 – Detecting Web Attacks](investigations/soc167-170-detecting-web-attacks/SOC167-170-Detecting-Web-Attacks.md) | Web attack | Command injection (`ls`, `whoami`), IDOR and LFI in web requests |

## Homelab Detections and Exploitation

- [Windows Endpoint Detection with Sysmon and Splunk](detections/splunk-01-windows-endpoint-detection/README.md) – process baselining and searches that detect encoded PowerShell and host recon bursts (simulated activity)
- [SSH Brute-force Detection and Response](detections/ssh-bruteforce-fail2ban-wazuh.md) – Hydra attack from Kali, detected in Wazuh, banned by fail2ban (simulated activity)
- [SSH Brute-force Detection with Splunk](detections/splunk-02-ssh-bruteforce-detection/README.md) – Universal Forwarder log ingestion, SPL hunting and a scheduled Splunk alert detecting a Hydra attack against SSH, correlated with fail2ban's ban (simulated activity)
- [Web Attack Detection and SOC Dashboard with Splunk](detections/splunk-03-web-attack-detection/README.md) – Apache log ingestion, detection of web scanning and attack payloads (SQLi, XSS, path traversal, Shellshock), a scheduled alert and a SOC overview dashboard (simulated activity)
- [VSFTPD 2.3.4 Backdoor Exploitation on Metasploitable2](investigations/vsftpd-234-backdoor-metasploitable/vsftpd-234-backdoor-metasploitable.md) – recon, exploitation and network evidence

## Lab Setup

Full build notes: [Homelab Setup](setup-notes/homelab-setup.md)

- **Host:** HP EliteBook 840 G3 (Windows, 16 GB RAM), connected via Wi-Fi to an Airtel ODU router
- **Virtualization:** Oracle VirtualBox, bridged network

| System | Role | Monitoring |
|---|---|---|
| Windows host | Endpoint and Splunk Enterprise server | Sysmon to Splunk and Wazuh |
| Ubuntu Server VM | Target running SSH and Apache, protected by fail2ban | Splunk Universal Forwarder (auth and web logs), Wazuh agent |
| Wazuh VM | Wazuh SIEM manager | Collects agent events |
| Kali Linux VM | Attacker and tooling box | – |
| Metasploitable VM | Vulnerable target | Network monitoring only |

## What I'm Documenting

- SIEM deployment and log ingestion (Splunk and Wazuh)
- Searches, alerts and dashboards built in Splunk
- Investigation walkthroughs (simulated incidents, log analysis)
- Tools learned along the way

## Goal

Build a public, recruiter-visible record of practical SOC skills and secure an entry-level SOC analyst role or internship.
