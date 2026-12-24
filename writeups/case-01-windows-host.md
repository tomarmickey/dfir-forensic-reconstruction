# Case 01: Windows Host Forensic Reconstruction

## 1. Executive Summary
* **Scenario / Room:** [Insert TryHackMe Room Name]
* **Initial Access:** [e.g., Phishing attachment / Exposed RDP]
* **Persistence Mechanism:** [e.g., Registry Run Key / Scheduled Task]
* **Objective:** [e.g., Credential dumping / Data exfiltration]

## 2. Master Incident Timeline (UTC)

| Timestamp (UTC) | Artifact Source | Event Description | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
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
