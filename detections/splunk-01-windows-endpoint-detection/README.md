# Windows Endpoint Detection with Sysmon and Splunk

## Objective
Collect Sysmon telemetry from a Windows host in Splunk, baseline normal process activity, simulate attacker behaviour and write searches that detect it.

## Environment
- Windows host `Nnamdi-PC` with Sysmon
- Splunk Enterprise on the same host, with the Splunk Add-on for Sysmon
- Index: `sysmon`

## 1. Log ingestion
Added to `inputs.conf`, followed by a restart of Splunk:

```ini
[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
renderXml = true
index = sysmon
```

![Sysmon event counts](images/01-sysmon-ingestion.png)

*1,392 events in 15 minutes across 7 Sysmon event types, confirming ingestion. Process creation (Event ID 1) dominates.*

## 2. Process baseline

```spl
index=sysmon EventCode=1
| stats count by ParentImage, Image
| sort - count
| head 15
```

![Top parent and child processes](images/02-process-baseline.png)

*Over 60 minutes, the busiest process pairs were mostly Splunk itself (for example splunk-optimize.exe, 3,159 launches). I did not exclude the Splunk folder from detections, because attackers can hide in trusted paths.*

## 3. Simulated activity
Run from PowerShell:

```powershell
whoami
net user
ipconfig /all
powershell.exe -EncodedCommand dwBoAG8AYQBtAGkA
powershell.exe -enc dwBoAG8AYQBtAGkA
```

## 4. Hunt

```spl
index=sysmon EventCode=1
(Image IN ("*\\whoami.exe", "*\\net.exe", "*\\ipconfig.exe") OR CommandLine="*-EncodedCommand*")
| table _time, User, ParentImage, Image, CommandLine
| sort _time
```

![Hunt results](images/03-recon-hunt.png)

*Five events: the three discovery commands, the encoded PowerShell launch, and the whoami.exe that the encoded command ran.*

## 5. Detection: Encoded PowerShell Execution
The hunt above only matched the full `-EncodedCommand` parameter. PowerShell also accepts short forms such as `-enc`, so the detection uses a regular expression ([search](searches/encoded-powershell.spl)).

![Encoded PowerShell detection](images/04-encoded-detection.png)

*Both tests detected: the long form at 15:57:50 and the short -enc form at 16:26:24, each with user, host and parent process.*

![Decoding the Base64 string](images/05-decoded-command.png)

*Both forms ran successfully. Decoding the string (UTF-16LE Base64) shows the hidden command was whoami.*

## 6. Detection: Host Recon Burst
Flags three or more distinct discovery tools run by the same user and parent process within a 2-minute window ([search](searches/host-recon-burst.spl)).

![Recon burst detection](images/06-recon-burst.png)

*One result: whoami, net and ipconfig launched from PowerShell in the 15:56 to 15:58 window.*

![Saved Splunk reports](images/07-saved-reports.png)

*Both detections saved as reports in Splunk.*

## MITRE ATT&CK mapping
| Technique | ID | Activity |
|---|---|---|
| PowerShell | T1059.001 | PowerShell execution |
| Command Obfuscation | T1027.010 | Base64-encoded command |
| System Owner/User Discovery | T1033 | `whoami` |
| Account Discovery: Local Account | T1087.001 | `net user` |
| System Network Configuration Discovery | T1016 | `ipconfig /all` |

## Triage verdict
True positive detections of authorised, simulated activity. No real compromise.

## Limitations and proposed fixes
The fixes below are proposals and have not been tested in this lab.

### 1. Only `powershell.exe` is covered
`pwsh.exe` and renamed copies are missed.

**Fix:** match the file's internal name instead of its path, by replacing the first line of the search:

```spl
index=sysmon EventCode=1 (OriginalFileName="PowerShell.EXE" OR OriginalFileName="pwsh.dll")
```

### 2. Recon search has few tools and fixed time windows
Other discovery tools are not counted, and a burst can be split across two 2-minute windows.

**Fix:** watch more tools and use a sliding window:

```spl
index=sysmon EventCode=1 Image IN ("*\\whoami.exe", "*\\net.exe", "*\\ipconfig.exe", "*\\systeminfo.exe", "*\\tasklist.exe", "*\\nltest.exe")
| sort 0 _time
| streamstats time_window=2m dc(Image) as distinct_tools, values(CommandLine) as commands by host, User, ParentImage
| where distinct_tools>=3
```

### 3. False positives
Administrators and software can trigger both searches.

**Fix:** check the user, parent process and decoded command for each hit. Exclude only specific, verified parent and command combinations, never whole folders.

## What I learned
Collect the logs, learn what is normal, then detect. Testing a detection with a variation of the attack shows gaps that the first test misses.
