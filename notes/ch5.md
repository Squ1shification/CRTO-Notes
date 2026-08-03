# Host Reconnaissance


After landing an initial Beacon on a target host, the immediate priority is to understand the environment before taking any further action. Host reconnaissance maps the local machine — its identity, users, security products, network posture, and installed software — to inform every subsequent decision in the engagement. Rushing past this phase leads to blown operations: triggering an EDR you didn't know was running, executing tools incompatible with the installed .NET version, or attempting lateral movement through a network segment that doesn't exist.

Everything in this chapter happens locally on the compromised host. Domain-level enumeration is a separate discipline that builds on what you learn here.


---


## Situational Awareness


Situational awareness is the structured process of answering a set of critical questions about the compromised host before performing any offensive actions. Each answer shapes which tools, techniques, and tradecraft are safe to use.


| Question | Why It Matters |
| --- | --- |
| What defensive products are running? | AV/EDR determines which tools and techniques are safe to use |
| Which users are logged in? | Identifies token theft and impersonation opportunities |
| What privileges does the current user hold? | Determines whether privilege escalation is needed |
| Are there mapped drives or interesting shares? | Reveals data exfiltration paths and lateral movement targets |
| What .NET and PowerShell versions are installed? | Dictates payload compatibility and AMSI bypass requirements |
| What local security policies apply? | UAC hardening, SMB signing, and credential guard affect technique selection |

The order matters. Identify security products first — before running any tool that might trigger them.


---


## Current User and Host Identity


The first commands establish who you are and where you are. These are API-only Beacon commands that generate minimal telemetry.

```
whoami /all
hostname
```

`whoami /all` returns the current username, SID, group memberships, and privileges. Pay attention to:

- **Group memberships** — membership in `BUILTIN\Administrators` means privilege escalation may not be needed (though UAC still applies at medium integrity)
- **Privileges** — `SeImpersonatePrivilege` enables Potato-style attacks; `SeDebugPrivilege` allows process injection into any process
- **Integrity level** — medium integrity is the default even for local admins; high integrity requires a UAC bypass

```
getuid
```

The Beacon `getuid` command returns the current user without spawning `whoami.exe`. Prefer this over `shell whoami` in production environments.


---


## Process Listing


The `ps` command lists all running processes with PID, parent PID, architecture (x86/x64), session ID, and owning user. The output is hierarchical — child processes appear indented under their parents.

```
ps
```

At medium integrity, visibility is limited to processes owned by the current user. At high integrity or SYSTEM, all processes are visible.

The process list serves multiple purposes:

- **Identifying security products** — look for well-known AV/EDR process names
- **Finding injection targets** — long-lived user-owned processes are ideal for fork-and-run or explicit injection
- **Detecting other operators** — multiple Beacon processes from the same team may indicate coordination issues

| Process Name | Product |
| --- | --- |
| `MsMpEng.exe` | Windows Defender |
| `MsSense.exe` | Microsoft Defender for Endpoint |
| `Sysmon64.exe` / `Sysmon.exe` | Sysmon |
| `elastic-agent.exe` | Elastic EDR |
| `elastic-endpoint.exe` | Elastic Endpoint Security |
| `CrowdStrike` processes | CrowdStrike Falcon |
| `SentinelAgent.exe` | SentinelOne |
| `CylanceSvc.exe` | Cylance |
| `cb.exe` / `cbcomms.exe` | Carbon Black |

The graphical process browser provides the same data in an interactive tree view:

```
process_browser
```


---


## Local Group Membership


Enumerating local group memberships reveals which accounts have administrative access to the host and which are configured for specific roles.

```
run net localgroup
run net localgroup Administrators
run net localgroup "Remote Desktop Users"
run net localgroup "Remote Management Users"
```

Members of `Administrators` are privilege escalation targets (or confirmation that you already have admin). Members of `Remote Desktop Users` and `Remote Management Users` indicate which accounts can access the host via RDP or WinRM — useful for planning lateral movement paths.


---


## Network Configuration


Network enumeration maps the host's connectivity, identifies segments it can reach, and reveals potential pivot points.

```
ipconfig
```

Look for multiple network interfaces — a host with interfaces on two subnets is a natural pivot point. Note the DNS server addresses, as they typically point to domain controllers.

```
arp -a
```

The ARP cache shows recently contacted hosts on the local subnet. This is a passive way to discover other machines without generating new network traffic.

```
run netstat -ano
```

Active connections reveal which services the host communicates with, including internal databases, file servers, and management interfaces. Listening ports indicate services running on the host itself.

```
run route print
```

The routing table shows which networks the host can reach and through which gateways. Combined with multiple interfaces, this reveals the host's role in the network topology.


---


## Network Shares and Drives


Mapped network drives and accessible shares are paths for both lateral movement and data exfiltration.

```
net share
drives
```

`net share` lists shares hosted by the current machine. `drives` lists all drive letters, including mapped network drives. Network drives mapped under the current user's session may point to file servers containing sensitive data.


---


## Logged-In Users


Other users with active sessions on the host may hold higher domain privileges. Identifying them creates opportunities for token theft or credential harvesting.

```
net logons
```

This returns the list of users with logon sessions on the current host. A domain admin logged into a workstation you've compromised is a direct escalation path.


---


## Installed Software and Versions


Understanding what software is installed helps identify attack surface (vulnerable applications), evasion requirements (security tools), and compatibility constraints (.NET version).

```powershell
reg query "HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP" /s
$PSVersionTable
```

.NET version determines which `execute-assembly` payloads will work. PowerShell version affects available cmdlets and security features — PowerShell 5.1 has full AMSI integration; older versions may not.

```
run wmic product get name,version
```

This lists installed software packages. Look for:

- **Security products** not visible in the process list (agents that run as services with non-obvious names)
- **Remote access tools** (TeamViewer, AnyDesk) that could provide alternative access channels
- **Development tools** (Visual Studio, Python) that indicate the machine's role and may provide execution options


---


## Registry Enumeration


The Windows registry stores security policies, persistence mechanisms, and configuration data critical to engagement planning.

| Subcommand | Description |
| --- | --- |
| `reg query [x86\|x64] [root\path]` | List all subkeys and values at the path |
| `reg queryv [x86\|x64] [root\path] [key]` | Read a specific value |

Supported root keys: `HKLM`, `HKCR`, `HKCC`, `HKCU`, `HKU`.

### UAC Configuration

```
reg query x64 HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System
```

Key values to check:

| Value | Meaning |
| --- | --- |
| `EnableLUA` | `1` = UAC enabled (default) |
| `ConsentPromptBehaviorAdmin` | `0` = no prompt, `1` = credential prompt on secure desktop, `2` = consent prompt on secure desktop, `5` = consent prompt (default) |
| `LocalAccountTokenFilterPolicy` | `1` = remote local admin access allowed (needed for PTH with local admins) |

### PowerShell Logging

```
reg query x64 HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query x64 HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription
```

If Script Block Logging or Transcription are enabled, PowerShell-based commands will generate detailed logs. Prefer BOFs and `execute-assembly` over `powershell`/`powerpick` in this case.

### Windows Defender Configuration

```
reg query x64 "HKLM\SOFTWARE\Microsoft\Windows Defender" /s
```

Check for exclusion paths, real-time protection status, and cloud-delivered protection settings.


---


## Host Enumeration with Seatbelt


Seatbelt is a C# tool that automates comprehensive host security auditing. It collects OS info, AV products, AppLocker status, LAPS configuration, PowerShell logging policies, audit settings, .NET versions, firewall rules, and web proxy settings in a single execution.

```
execute-assembly C:\Tools\Seatbelt.exe -group=system
```

The `-group=system` flag runs all system-level checks. For targeted enumeration:

```
execute-assembly C:\Tools\Seatbelt.exe AntiVirus
execute-assembly C:\Tools\Seatbelt.exe AppLocker
execute-assembly C:\Tools\Seatbelt.exe PowerShellSettings
execute-assembly C:\Tools\Seatbelt.exe AuditPolicies
```

Seatbelt runs via `execute-assembly` (fork and run), so it spawns a temporary process and loads the CLR. In heavily monitored environments, consider running individual checks via BOFs instead.


---


## Web Proxy Detection


If Seatbelt or manual enumeration reveals a web proxy, HTTP/S C2 faces several challenges that may require configuration changes or protocol switching.

| Challenge | Impact |
| --- | --- |
| Web categorization | Domains in blocked categories become unusable for C2 |
| HTTPS offloading | Organizations with internal PKI decrypt and inspect HTTPS traffic |
| Content filtering | Proxy can scan payloads and block suspicious file types |
| Authentication | Proxy may require AD authentication; SYSTEM-context Beacons cannot authenticate |

If a proxy blocks HTTP C2, consider switching to DNS Beacon or using a domain that passes categorization checks.


---


## Screenshots and Visual Reconnaissance


Screenshots reveal what the user is actively working on — applications, documents, internal portals, and credentials visible on screen.

| Command | Behavior |
| --- | --- |
| `printscreen` | Sends PrintScr keypress, grabs from clipboard, then clears it |
| `screenshot` | Uses a post-ex DLL to capture the screen directly (no clipboard interference) |
| `screenwatch` | Continuous screenshots at each Beacon check-in |

```
screenshot
```

For sustained monitoring:

```
screenwatch
```

Stop with:

```
jobs
jobkill [JID]
```

All screenshot output goes to View > Screenshots in the Cobalt Strike UI, not the Beacon console.


---


## Keylogger and Clipboard


The keylogger captures keystrokes from the user who owns the target process. It runs as a background job with output sent to View > Keystrokes.

```
keylogger
```

To capture keystrokes from a different user, inject into a process they own:

```
keylogger [pid] [x86|x64]
```

The clipboard command captures current clipboard text — effective for grabbing credentials from password managers:

```
clipboard
```


---


## File Browser


The graphical file browser provides interactive directory navigation without repeated `ls` commands.

```
file_browser
```

It can also be accessed via right-click on a Beacon > Explore > File Browser. Greyed-out directories have not been listed yet — double-click to enumerate. Closing the tab discards cached data.


---


## OPSEC Considerations


- Prefer API-only Beacon commands (`ls`, `ps`, `getuid`, `pwd`) over shell equivalents (`dir`, `tasklist`, `whoami`). API-only commands execute within the Beacon process and generate no child process creation events.
- `shell` spawns `cmd.exe` as a child process, creating both a process creation event and command-line logging. Use `run` instead when executing standalone executables.
- `execute-assembly` loads the CLR and spawns a temporary process — it generates .NET assembly load ETW events. For simple checks, BOFs are lighter.
- Running Seatbelt with `-group=all` collects everything but generates significant activity. Use targeted groups or individual checks in high-security environments.
- Screenshot and keylogger jobs run continuously until killed. Don't forget to clean them up — abandoned jobs continue generating data and consuming resources.
- The `ps` command at medium integrity only shows your own processes. Elevate before using process lists for security product detection.
