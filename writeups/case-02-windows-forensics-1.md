# Case 02: Windows Registry & Offline Hive Forensics

## 1. Executive Summary
* **Scenario / Room:** TryHackMe — Windows Forensics 1 (Offline Registry Triage)
* **Host Investigated:** `THM-4N6` (Windows Build `19044`, TimeZone: `Pakistan Standard Time`)
* **Primary Evidence Sources:** `SAM`, `SYSTEM`, `SOFTWARE`, `NTUSER.DAT` (including transaction log replay `.LOG1` / `.LOG2` into clean copies)
* **Objective:** Offline reconstruction of user accounts, USB device connections, recent file access, and program execution artifacts using Registry Explorer

## 2. Master Incident Timeline (UTC)

| Timestamp (UTC) | Artifact Source | Event Description | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| `2021-11-24 18:18:48` | `NTUSER.DAT` (`RecentDocs`) | `ChangeLog.txt` accessed by user `THM-4n6` | T1083 |
| `2021-11-24 18:27:02` | `SYSTEM` (`USBSTOR\...\Properties\...\0066`) | `USB3.0 External_Device` last connected | T1052 |
| `2021-11-24 18:40:06` | `SYSTEM` (`USBSTOR\...\Properties\...\0066`) | `Kingston DataTraveler 2.0` (`USB`) last connected | T1052 |
| `2021-11-30 10:56:19` | `NTUSER.DAT` (`RecentDocs` / Notepad) | File opened via `notepad.exe` from `C:\Program Files\Amazon\Ec2ConfigService\Settings` | T1005 |
| `2021-12-01 13:00:34` | `NTUSER.DAT` (`UserAssist` / `ShellBags`) | `EZtools` opened on host `THM-4N6` | T1059 |
| `2021-12-01 13:06:47` | `NTUSER.DAT` (`ShellBags`) | `My Computer` last interacted with on host `THM-4N6` | T1082 |

## 3. Forensic Artifacts & Hive Paths
* **System & Account Hives:** `C:\Windows\System32\config\SAM`, `SYSTEM`, `SOFTWARE`, `SECURITY`, `DEFAULT`
* **AmCache Hive:** `C:\Windows\AppCompat\Programs\Amcache.hve`
* **User Hive:** `C:\Users\THM-4n6\NTUSER.DAT`
* **Key Registry Paths Inspected:**
  * `SAM\Domains\Account\Users` (User RIDs, login counts, password hints)
  * `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs` (`ChangeLog.txt`)
  * `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count` (`Z:\setups\python-3.8.2.exe`)
  * `SYSTEM\CurrentControlSet\Enum\USBSTOR\Disk&Ven_Kingston&Prod_DataTraveler_2.0&Rev_PMAP\1C6F654E59A3B0C179D366AE&0\Properties\{83da6326-97a6-4088-9453-a19231573b29}\0066`

## 4. Key Findings
* **System Info:** Hostname `THM-4N6`, OS Build `19044`, LastKnownGood ControlSet `1`, DHCP IP `192.168.100.58`
* **User Accounts (`SAM`):** 3 user-created accounts (`THM-4n6` RID 1001, `thm-user` RID 1002, `thm-user2` RID 1003); `thm-user2` had 0 logins; `THM-4n6` password hint `count`; Guest account RID `501`
* **Execution Evidence:** `Z:\setups\python-3.8.2.exe` executed via `UserAssist`; File Explorer launched `26` times
* **External Devices:** Kingston DataTraveler 2.0 (`1C6F654E59A3B0C179D366AE&0`, friendly name `USB`) last connected `2021-11-24 18:40:06`
* **Dirty Hive Replay:** Replayed `.LOG1` transaction logs into clean copies (`SYSTEM_clean`, `NTUSER.DAT_clean`) prior to extraction to ensure up-to-date registry state

## 5. Indicators of Compromise / Tracked Entities
* **Host / IP:** `THM-4N6`, `192.168.100.58`
* **Accounts:** `thm-user2` (never logged in)
* **Files & Installers:** `ChangeLog.txt`, `Z:\setups\python-3.8.2.exe`
* **USB Serial:** `1C6F654E59A3B0C179D366AE&0`

## 6. Automated Timeline Validation Output
Command executed against `data/case-02-timeline.csv` and `data/case-02-iocs.json`:
```bash
python verification-scripts/timeline_validator.py data/case-02-timeline.csv data/case-02-iocs.json
```
Result:
```json
{
  "total_events_validated": 6,
  "chronological_integrity": true,
  "anomalies": [],
  "iocs_verified": [
    "ChangeLog.txt",
    "1C6F654E59A3B0C179D366AE&0",
    "THM-4N6"
  ],
  "unmatched_iocs": [
    "python-3.8.2.exe",
    "192.168.100.58",
    "thm-user2"
  ]
}
```
