# Homelab Setup

## Goal

A small, realistic environment for practicing attack and detection workflows: vulnerable targets, an attacker box, and two SIEMs (Splunk and Wazuh) to monitor everything that happens between them.

## Physical/Network Layout

- A home Airtel router acts as the gateway, with multiple devices on the LAN.
- **Windows host** (HP EliteBook 840 G3, 16GB RAM) — the physical machine everything runs on, connected via Wi-Fi. It runs Splunk Enterprise, a Wazuh agent and Sysmon directly (not virtualized).
- **Oracle VirtualBox**, running on the Windows host, hosts four VMs, all on a **Bridged Adapter** — meaning each VM gets its own IP directly on the home LAN, as if it were a separate physical device.

| Machine | Role | Monitoring |
|---|---|---|
| Windows host | Physical machine, endpoint and Splunk server | Sysmon, Wazuh agent |
| Kali Linux | Attacker box | – |
| Ubuntu Server | Target running SSH and Apache | Splunk Universal Forwarder, Wazuh agent, fail2ban |
| Wazuh (on Ubuntu-based VM) | Wazuh SIEM manager and dashboard | – |
| Metasploitable2 | Vulnerable target | Network-monitored only |

*(IPs are DHCP-assigned and have changed before, including the subnet, so I check them with `ip a` (Linux) or `ipconfig` (Windows) before each exercise.)*

## Splunk Deployment

- **Splunk Enterprise** runs on the Windows host.
- A **Splunk Universal Forwarder** on the Ubuntu server sends logs to it.

| Index | Source | Used for |
|---|---|---|
| `sysmon` | Sysmon on the Windows host | Process baselining, encoded PowerShell, recon bursts |
| `ubuntu` | `/var/log/auth.log` | SSH brute-force detection |
| `web` | `/var/log/apache2/access.log` | Web scanning and attack payload detection |

A **SOC Overview** dashboard brings the three sources together.

## Wazuh Deployment

- Wazuh manager and dashboard are installed and running.
- **Agent 001** is deployed on the **Windows host** (hostname: `Nnamdi-PC`), alongside **Sysmon** for detailed process/event logging — confirmed flowing into the Wazuh dashboard.
- **Agent 002** is deployed on the **Ubuntu server**, also confirmed reporting.
- **Metasploitable2** doesn't run an agent — it's too old to support one, so I monitor it passively at the network level instead (packet capture, not host telemetry). This means any detection I build involving Metasploitable has to rely on network evidence rather than endpoint logs, which I think is actually a useful constraint to work within.

## Design Notes / Gotchas

- Interface naming isn't consistent across my VMs — the Ubuntu server's interface came up as `enp0s3` (predictable naming), while other lab machines still use the older `eth0` convention. I ran into this while writing tcpdump commands and now check `ip a` first instead of assuming.
- My lab uses bridged networking, so it's exposed on the home LAN rather than isolated. While that is fine for a personal lab, it's a gap I'm keeping in mind — a "real" environment would need proper segmentation (this matters more now that Ubuntu runs a web server), and I'll be noting that in my detection/remediation sections where it's relevant.

- The Windows host is both the Splunk server and a monitored endpoint. In production the SIEM would run on a separate, hardened server.

## Why This Setup

This mirrors, at a small scale, what a SOC analyst deals with day to day: a mix of monitored (agent-based) and unmonitored (network-only) assets, requiring both host-based and network-based detection skills — not just one or the other.
