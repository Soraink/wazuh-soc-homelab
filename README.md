# SOC Home Lab — Build Log

*A self-built Wazuh SIEM detection lab · December 2026*

## Skills demonstrated

- Deploying and configuring a SIEM (Wazuh single-node on Docker) with endpoint telemetry (Sysmon)
- Alert triage and investigation written up as L1 tickets: evidence, MITRE ATT&CK mapping, and true/false-positive verdicts
- Pivoting from SIEM alerts to raw endpoint logs by ProcessGuid
- Identifying and explaining a real detection gap in brute-force correlation
- Network isolation and host-only lab design

## Overview

A self-built SOC lab to practice detecting and investigating attacks. A Windows 11 endpoint runs Sysmon and a Wazuh agent that ships its events to a single-node Wazuh SIEM. A Kali Linux VM sits on the same isolated network for recon. Suspicious activity, including simulated failed logins, is caught in Wazuh and worked as tickets.

![Lab architecture: 2 VMs, 1 SIEM](images/1.png)

Everything runs on one isolated host-only network; only the Wazuh agent ports leave it, and only to the host.

## Phase 1: Host preparation

The lab runs on one Arch Linux PC with 19 GB of RAM, using VirtualBox for the VMs and Docker for Wazuh.

- **Hypervisor:** VirtualBox
- **Containers:** Docker, already running the existing homelab services.

## Phase 2: Isolated lab network

All VMs sit on a VirtualBox host-only network, so test attacks never reach the home network or the internet.

| Setting | Value |
| --- | --- |
| Network | `vboxnet0` |
| Host address | 192.168.56.1/24 (Wazuh agents report here) |
| DHCP | Enabled |
| Internet for VMs | A second NAT adapter, only while downloading tools; disconnected before attacks |

Isolation check from Kali with NAT off: `ping 192.168.56.1` works, `ping 8.8.8.8` fails.

![VirtualBox Network Manager showing vboxnet0, 192.168.56.1/24, DHCP enabled](images/2.png)

## Phase 3: Wazuh deployment

Wazuh v4.14.11 runs as the official single-node Docker stack (manager, indexer, dashboard) in `~/homelab/wazuh-docker/single-node`.

```fish
cd ~/homelab
git clone https://github.com/wazuh/wazuh-docker.git
cd wazuh-docker/single-node
git checkout v4.14.11
```

Port mapping was changed before first start to avoid a conflict and to reduce exposure:

| Service | Port | Bound to | Why |
| --- | --- | --- | --- |
| Dashboard | 8443 (was 443) | 127.0.0.1 | 443 is used by Tailscale; dashboard reachable from this PC only |
| Indexer | 9200 | 127.0.0.1 | Database stays local |
| Manager API | 55000 | 127.0.0.1 | API stays local |
| Agent events | 1514 | All interfaces | VMs send logs to 192.168.56.1 |
| Agent enrollment | 1515 | All interfaces | VMs register with the manager |

Next steps:

```fish
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
```

Dashboard: https://localhost:8443

**Result:** certificates generated and all three containers running. The dashboard loaded with 46 medium and 140 low severity alerts before any agent was added; these come from the manager monitoring its own container.

![docker compose up pulling the Wazuh images, and docker compose ps showing all three containers up](images/3.png)

![Wazuh dashboard home on first login: no agents yet, 46 medium and 140 low alerts](images/4.png)

![Threat Hunting events: CIS Benchmark SCA checks on the manager container](images/5.png)

## Phases 4–6: Endpoints

- [x] Windows 11 Pro VM (4 GB, 2 CPU), host-only + NAT
- [x] Sysmon on (SwiftOnSecurity config)
- [x] Wazuh agent active on Windows (`win11-victim`)
- [x] Agent pulling the Sysmon logs
- [x] RDP on
- [x] Kali on host-only, recon only
- [x] Isolation checked: no internet with NAT off

Windows 11 victim VM settings:

![Win11 VM system settings: 4096 MB, TPM 2.0, UEFI, Secure Boot](images/6.png)

![Adapter 1: host-only on vboxnet0](images/7.png)

![Adapter 2: NAT for setup downloads](images/8.png)

The VM got 192.168.56.101 on the lab network and reached the host:

![ipconfig and ping 192.168.56.1 from Windows](images/9.png)

Sysmon installed and logging (Event IDs 1, 12, 13 within minutes):

![Sysmon install output](images/10.png)

![Event Viewer: Sysmon Operational log](images/11.png)

Agent registered and active in Wazuh:

![Agent installed with the dashboard's deploy command (manager 192.168.56.1, name win11-victim)](images/12.png)

![Wazuh Endpoints: win11-victim active, 192.168.56.101, Windows 11 Pro, v4.14.11](images/13.png)

Sysmon channel added to the agent's `ossec.conf` (`Microsoft-Windows-Sysmon/Operational`, `eventchannel`). Sysmon-based Wazuh rules fired within minutes (696 events):

![Wazuh events from win11-victim: Sysmon rules 92205, 92066 and 92021](images/14.png)

Brute-force target prepared: a deliberately weak local account `labadmin`, added to Remote Desktop Users so it can sign in over RDP:

![lusrmgr: labadmin is a member of Remote Desktop Users and Users](images/15.png)

Isolation check: Kali got the IP 192.168.56.102, and `ping 8.8.8.8` fails (no internet). Windows ignores ping (firewall blocks ICMP), but `nmap -p 3389` shows RDP open, so the lab network works.

![ip a shows eth0 at 192.168.56.102 and eth1 down; nmap -Pn -p 3389 shows 3389/tcp open ms-wbt-server](images/16.png)

## Investigations log

Each simulated attack gets one row: what fired, the evidence, and a verdict L2 can act on.

![Detection pipeline: endpoint to dashboard](images/17.png)

| Date | Attack simulated | Wazuh alert (rule ID) | Evidence and IOCs | MITRE ATT&CK | Verdict | Ticket |
| --- | --- | --- | --- | --- | --- | --- |
| Dec 7, 2026 | Failed logins against `labadmin` (6 wrong passwords at the lock screen) | 60122 ×6, level 5 (Logon Failure - Unknown user or bad password). No correlation alert (60204) fired. | Target `labadmin`, Logon Type 2 (local keyboard), no source IP, 6 failures in ~2s on win11-victim (22:59:27) | T1110 Brute Force | True positive (benign/authorized test). Detection gap noted: local failures don't trip the brute-force rule. | INV-003 |
| Dec 7, 2026 | fired during setup | Executable dropped in folder commonly used by malware, level 15 | 64-bit PowerShell as SORA\vboxuser (PID 6336, High integrity) wrote `C:\Users\vboxuser\AppData\Local\Temp\__PSScriptPolicyTest_*.ps1`; parent WindowsTerminal.exe; no command-line arguments | T1105 Ingress Tool Transfer (rule mapping) | False positive (benign true positive): admin opened PowerShell | INV-002 |
| Dec 6, 2026 | fired during setup | 92205, level 9; related 92066, 92021 | 32-bit PowerShell as SYSTEM (PID 7044) wrote `C:\Windows\SystemTemp\__PSScriptPolicyTest_*.ps1`; parent command queries whether the Guest account (SID -501) is disabled; working directory `C:\Program Files (x86)\ossec-agent\` | T1105 Ingress Tool Transfer (rule mapping) | False positive: Wazuh agent's own SCA check | INV-001 |

### INV-003: Repeated failed logins against `labadmin`

**Verdict: true positive, authorized test.** Six wrong passwords typed by hand at the `labadmin` lock screen to fake a brute force. Wazuh caught every one, but no brute-force alert fired because the attempts were local. That gap is the main finding.

![Why local failures don't group into a brute-force alert but a networked attack does](images/18.png)

1. **Alerts:** six 60122 hits (level 5, "Logon Failure - Unknown user or bad password") on win11-victim, 22:59:27 to 22:59:29 on Dec 7. One per wrong password (Event ID 4625).
2. **Evidence:** account `labadmin`, `logonType` `2` (local keyboard). A Type 2 failure has no source IP, since it came from the console and not the network.
3. **Detection gap:** rule 60204 (Multiple Windows Logon Failures) did not fire. Only 6 attempts, under its threshold of about 8, and local failures have no source IP for Wazuh to group on. A real RDP brute force would carry an IP and trip it.
4. **Analyst takeaway:** the same wrong passwords look different to the SIEM depending on how they arrive. Six level-5 alerts with nothing tying them together is the kind of noise an L1 has to spot and group by hand.
5. **Follow-up:** to make 60204 fire, run the attempts over RDP so they carry an IP, or lower its threshold for the lab. An Ubuntu VM later would add SSH brute-force practice, where IPs are always present.

![Wazuh events: six rule 60122 Logon Failure hits on win11-victim](images/19.png)

![Searching rule.id 60204 returns "No results": the brute-force correlation alert never fired](images/20.png)

### INV-002: Executable dropped in a folder commonly used by malware (level 15)

**Verdict: false positive.** At 12:14 AM, SORA\vboxuser opened an admin PowerShell from Windows Terminal during setup. PowerShell drops a policy-test file into Temp on startup, and that file tripped the rule. Nothing malicious. Closed.

1. **Alert:** level 15 on win11-victim at 12:14 AM, Dec 7. The rule fires when an executable or script lands in a folder malware likes, here `AppData\Local\Temp` (Sysmon Event ID 11).
2. **Event details:** the file was `__PSScriptPolicyTest_uvlvnavi.oyr.ps1`, written by 64-bit `powershell.exe` as SORA\vboxuser. Unlike INV-001, a real user ran this, not the agent as SYSTEM.
3. **Pivot:** the ProcessGuid search failed at first because DQL needs `field:"value"`, like `data.win.eventdata.processGuid:"{…}"`. Then searched the endpoint Sysmon log for ProcessGuid `{9aefe496-d01b-6b15-c503-000000000600}`.
4. **Root cause:** Sysmon Event ID 1 shows the parent was `WindowsTerminal.exe` (user vboxuser), a plain `powershell.exe` with no arguments, run from `C:\Users\vboxuser\` at High integrity because the terminal was opened as admin for the Sysmon install. Signed Microsoft binary, no encoding, no hidden window, no download, and the timing lines up with setup.
5. **Follow-up:** tune the rule to skip `__PSScriptPolicyTest_*` when the parent is known-good.

![Sysmon Event ID 1: parent WindowsTerminal.exe, user SORA\vboxuser, plain powershell.exe, High integrity](images/21.png)

### INV-001: PowerShell created a script in a Windows system folder

**Verdict: false positive.** It came from the Wazuh agent's own configuration audit, not an attacker.

1. **Alert:** rule 92205 (level 9) on win11-victim at 11:49 PM, Dec 6. It fires when PowerShell creates a script or executable under `Windows\System`, `SysWOW64`, or `Temp` (Sysmon Event ID 11).
2. **Event details:** the file was `__PSScriptPolicyTest_5pq1zjc3.zkg.ps1` in `C:\Windows\SystemTemp`. PowerShell writes and deletes this test file every time it starts to check its execution policy, which also explains the paired delete alerts (92021).
3. **Pivot:** Wazuh had no process-creation event for this, since it only indexes rule matches. Searched the endpoint Sysmon log by ProcessGuid `{9aefe496-ca5c-6b15-4002-000000000600}`.
4. **Root cause:** Sysmon Event ID 1 shows `powershell -NoProfile -Command` checking whether the built-in Guest account is disabled, run as SYSTEM from `C:\Program Files (x86)\ossec-agent\`. That is a CIS benchmark check the agent runs itself.
5. **Follow-up:** tune the rule so the agent's own SCA PowerShell stops raising level 9 alerts.

![Wazuh event for rule 92205: SysWOW64 PowerShell as SYSTEM creating __PSScriptPolicyTest .ps1](images/22.png)

![Rule 92205 definition: Sysmon Event 11, Windows system/syswow64/temp pattern, MITRE T1105](images/23.png)

![Sysmon Event ID 1 for the same ProcessGuid: Guest account check run from the ossec-agent folder](images/24.png)

## References

Tools and documentation this lab was built from:

- [Wazuh — Docker deployment (single-node)](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html) — the stack, certificate generation, and port setup
- [Wazuh — ruleset and rule syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/index.html) — how rules and alert levels work (60122, 60204, 92205)
- [Microsoft Sysinternals — Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) — endpoint process, network, and file logging
- [SwiftOnSecurity — sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) — the Sysmon configuration used
- [MITRE ATT&CK — T1110 Brute Force](https://attack.mitre.org/techniques/T1110/)
- [MITRE ATT&CK — T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/)
- [Oracle VirtualBox — User Manual](https://www.virtualbox.org/manual/) — VMs and host-only networking
