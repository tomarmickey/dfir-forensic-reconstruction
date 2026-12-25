# Case 01: Windows Host Forensic Reconstruction

## 1. Executive Summary
* **Scenario / Room:** [Insert TryHackMe Room Name]
* **Initial Access:** [e.g., Phishing attachment / Exposed RDP]
* **Persistence Mechanism:** [e.g., Registry Run Key / Scheduled Task]
* **Objective:** [e.g., Credential dumping / Data exfiltration]

## 2. Master Incident Timeline (UTC)

| Timestamp (UTC) | Artifact Source | Event Description | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |# Case 01: Windows Host Forensic Reconstruction

## 1. Executive Summary
* **Scenario / Room:** TryHackMe — Investigating Windows (Windows Server 2016 Datacenter)
* **Compromise Date:** `2019-03-02`
* **Initial Access & Privilege Activity:** Special privileges assigned to a new logon (Event ID 4672) at `2019-03-02 16:04:49`
* **Persistence Mechanisms:** Registry Run key (`UpdateSvc`), Scheduled Task (`Clean file system`), and IIS `.jsp` webshells
* **Objective:** Credential dumping (`mimikatz`), reverse/bind listener access, firewall weakening, and DNS poisoning

## 2. Master Incident Timeline (UTC)

| Timestamp (UTC) | Artifact Source | Event Description | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| `2019-03-02 16:04:49` | Security Event Log (Event ID 4672) | Special privileges assigned to new logon during compromise window | T1078 |
| `2019-03-02 16:37:00` | Filesystem (`C:\TMP\`) | Staging directory populated with `mim.exe`, `p.exe`, `nc.ps1`, `WMIbackdoor.ps1`, `schtasks-backdoor.ps1` | T1059 |
| `2019-03-02 16:40:00` | Registry (`HKLM\...\Run\UpdateSvc`) | Persistence established executing `C:\TMP\p.exe -s \\10.34.2.3 'net user' > C:\TMP\o2.txt` | T1547.001 |
| `2019-03-02 16:42:00` | Scheduled Task (`Clean file system`) | Daily persistence task executing `C:\TMP\nc.ps1` listening on local port `1348` | T1053.005 |
| `2019-03-02 16:44:00` | IIS Webroot (`C:\inetpub\wwwroot\`) | Webshells `b.jsp` and `tests.jsp` uploaded alongside `shell.gif` | T1505.003 |
| `2019-03-02 16:45:00` | Windows Firewall (`wf.msc`) | Inbound rule `Allow outside connections for development` opened on TCP `1337` | T1562.004 |
| `2019-03-02 16:46:00` | Hosts File (`C:\Windows\System32\drivers\etc\hosts`) | DNS poisoning redirecting `google.com` and `www.google.com` to `76.32.97.132` | T1565.001 |

## 3. Forensic Artifacts & Extraction Commands
* **OS & Local Accounts:**
  ```powershell
  (Get-WmiObject Win32_OperatingSystem).Caption
  Get-LocalUser | Select Name,Enabled,LastLogon
  net localgroup Administrators
  ```
* **Registry Run Keys & Hosts File:**
  ```powershell
  reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run
  type C:\Windows\System32\drivers\etc\hosts
  ```
* **Scheduled Tasks & Staging Artifacts:**
  ```powershell
  Get-ScheduledTask | Where TaskPath -eq "\" | Select TaskName,Actions
  (Get-ScheduledTask -TaskName 'Clean file system').Actions
  dir C:\TMP
  dir C:\inetpub\wwwroot
  ```
* **Security Event Log (Event ID 4672):**
  ```powershell
  Get-EventLog -LogName Security -InstanceId 4672 | Select -Last 10 TimeGenerated
  ```

## 4. Key Findings
* **Operating System:** Microsoft Windows Server 2016 Datacenter
* **Admin Accounts Observed:** `Administrator`, `Guest`, `Jenny` (plus `ssm-user`)
* **Startup Connection:** `UpdateSvc` Run key launches `C:\TMP\p.exe -s \\10.34.2.3 'net user' > C:\TMP\o2.txt`
* **Scheduled Task:** `Clean file system` executes `C:\TMP\nc.ps1` daily listening on local port `1348`
* **Credential Dumping:** `mimikatz` binaries and output found in `C:\TMP\mim.exe` and `C:\TMP\mim-out.txt`
* **Webshells:** `.jsp` webshells (`b.jsp`, `tests.jsp`) uploaded to `C:\inetpub\wwwroot\`
* **Firewall Rule:** Custom inbound rule `Allow outside connections for development` opening TCP port `1337`
* **DNS Poisoning:** `C:\Windows\System32\drivers\etc\hosts` maps `google.com` and `www.google.com` to `76.32.97.132`

## 5. Indicators of Compromise (IOCs)
* **Internal Pivot / Startup IP:** `10.34.2.3`
* **External C2 IP:** `76.32.97.132`
* **Poisoned Domain:** `google.com` / `www.google.com`
* **Open Ports:** TCP `1337` (Inbound Firewall), Local `1348` (`nc.ps1`)
* **Malicious Files:** `C:\TMP\mim.exe`, `C:\TMP\p.exe`, `C:\TMP\nc.ps1`, `C:\TMP\WMIbackdoor.ps1`, `C:\TMP\schtasks-backdoor.ps1`, `C:\TMP\somethingwindows.dmp`, `C:\inetpub\wwwroot\b.jsp`, `C:\inetpub\wwwroot\tests.jsp`

## 6. Automated Timeline Validation Output
Command executed against `data/case-01-timeline.csv` and `data/case-01-iocs.json`:
```bash
python verification-scripts/timeline_validator.py data/case-01-timeline.csv data/case-01-iocs.json
```
Result:
```json
{
  "total_events_validated": 7,
  "chronological_integrity": true,
  "anomalies": [],
  "iocs_verified": [
    "10.34.2.3",
    "76.32.97.132",
    "mim.exe",
    "nc.ps1",
    "b.jsp",
    "tests.jsp",
    "1337",
    "1348",
    "google.com"
  ],
  "unmatched_iocs": []
}
```
| `YYYY-MM-DD HH:MM:SS` | Event Log (Security 4624) | Initial suspicious logon | T1078 |
| `YYYY-MM-DD HH:MM:SS` | Prefetch / Amcache | Malicious binary executed | T1059 |
| `YYYY-MM-DD HH:MM:SS` | Registry (`HKCU\...\Run`) | Persistence established | T1547.001 |

## 3. Forensic Artifacts & Extraction Commands
* **Artifact Path:** `C:\Windows\System32\winevt\Logs\Security.evtx`
* **Command Used:**
  ```powershell
  Get-WinEvent -Path .\Security.evtx -FilterXPath "*[System[(EventID=4624)]]"
  ```

## 4. Cross-Source Timeline Verification
* **Corroboration:** Verified execution timestamps by cross-referencing Prefetch last-run times against Windows Defender operational logs and network PCAP connection timestamps.

## 5. Indicators of Compromise (IOCs)
* **IP Addresses:** `198.51.100[.]42`
* **File Paths:** `C:\Users\Public\update.exe`
* **SHA-256:** `[Insert Hash]`
