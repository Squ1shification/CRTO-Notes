# Command & Control


Command and control (C2) is the backbone of any red team operation. In essence, C2 is a malicious client-server model where an agent running on a compromised host (the Beacon) communicates with an attacker-controlled server (the Team Server) to receive instructions, execute them, and return results. This chapter covers how to set up Cobalt Strike's infrastructure, configure listeners, generate payloads, and interact with Beacons.


---


## Team Server


The Team Server is a Linux application that serves as the central controller for an engagement. It manages all Beacon sessions, stores engagement data, builds the data model for reports, and handles all C2 communications. It is recommended to run the Team Server inside a `tmux` session so it persists if the SSH connection drops.


### Starting the Team Server


```bash
tmux new -s teamserver
cd /opt/cobaltstrike
sudo ./teamserver [team-server-ip] [shared-password] [path/to/c2-profile]
```


The three required arguments are:

- **Team Server IP** — the IP address the server binds to (use the external IP if behind a redirector)
- **Shared password** — the password operators use to connect their clients
- **Malleable C2 profile** — the traffic profile that shapes how Beacon communicates


### Running as a systemd Service


Running the Team Server as a systemd service lets it start automatically on boot, removing the need to SSH in and start it manually each time.


Create the service file:

```bash
sudo nano /etc/systemd/system/teamserver.service
```


Paste the following:

```ini
[Unit]
Description=Cobalt Strike Team Server
After=network.target
StartLimitIntervalSec=0

[Service]
Type=simple
Restart=always
RestartSec=1
User=root
WorkingDirectory=/opt/cobaltstrike
ExecStart=/opt/cobaltstrike/teamserver [team-server-ip] [shared-password] c2-profiles/normal/webbug.profile

[Install]
WantedBy=multi-user.target
```


Enable and start:

```bash
sudo systemctl daemon-reload
sudo systemctl start teamserver.service
sudo systemctl enable teamserver.service
sudo systemctl status teamserver.service
```


### Connecting the Client


Launch the Cobalt Strike client (GUI) from a Windows or Linux workstation and connect to the Team Server:

![Cobalt Strike connect dialog](../images/cs-connect-dialog.png)

- **Host** — Team Server IP address
- **Port** — the port displayed when the Team Server starts (default `50050`)
- **User** — any alias for your operator name
- **Password** — the shared password


Multiple operators can connect to the same Team Server simultaneously. All actions and Beacon output are shared across connected clients, enabling collaborative operations.


---


## Distributed Operations


The standard deployment pattern for real engagements uses multiple Team Servers, each dedicated to a different operational function:


| Server | Purpose |
| --- | --- |
| **Staging** | Handles initial access payloads and short-lived callbacks. If burned, only the initial foothold is lost. |
| **Post-Exploitation** | Active operator tasking — enumeration, lateral movement, credential theft. Most operator interaction happens here. |
| **Long Haul** | Low-and-slow persistence channel with long sleep intervals. Designed to survive if the other servers are discovered. |


![Distributed operations — staging, post-ex, and long haul team servers](../images/distributed-ops.png)

The Cobalt Strike client can connect to all three servers simultaneously and aggregate sessions into a single view. If the post-exploitation server is discovered and blocked, the long haul server maintains access for re-engagement.


---


## Listener Management


A listener defines the protocol and parameters Beacon uses to communicate with the Team Server. Listeners are created from `Cobalt Strike > Listeners > Add`.


### Egress Listeners


Egress listeners communicate directly through the network boundary to the Team Server. These are the primary communication channels.


| Listener | Protocol | Description |
| --- | --- | --- |
| **HTTP/HTTPS** | HTTP GET/POST | Beacon sends GET requests to fetch tasks and POST requests to return results. The Team Server runs a built-in web server. |
| **DNS** | A / AAAA / TXT | Beacon communicates via DNS record lookups. TXT records are preferred because they carry the most data. Requires NS record delegation so the Team Server is authoritative for the queried subdomain. |


#### HTTP Listener Configuration

![HTTP listener configuration](../images/http-listener.png)

| Setting | Purpose |
| --- | --- |
| **HTTP Hosts** | IPs or domains Beacon sends requests to. Can point to the Team Server directly or to redirectors (Apache, NGINX, iptables, socat). |
| **HTTP Host (Stager)** | Single host used by stager payloads to fetch the full Beacon stage. |
| **HTTP Port (C2)** | Port Beacon connects to (typically `80` or `8080` for HTTP, `443` for HTTPS). |
| **HTTP Port (Bind)** | Port the Team Server web server binds to locally. Useful for port bending through redirectors. |
| **HTTP Host Header** | Propagated into the payload for domain fronting configurations. |
| **HTTP Proxy** | Override system proxy with a hardcoded HTTP or SOCKS proxy. |
| **Guardrails** | Prevent stageless payloads from executing unless criteria match: IP address, username, hostname, or domain. |


#### Host Rotation Strategies


When multiple HTTP hosts are configured, the rotation strategy controls how Beacon distributes requests across them:


| Strategy | Behavior |
| --- | --- |
| `round-robin` | Loops through hosts sequentially, one request per host before cycling. |
| `random` | Randomly selects a host for each request. |
| `failover-x` | Uses the same host until *x* consecutive failures, then moves to the next. |
| `failover-m/h/d` | Uses the same host until continuous failures over a time period, then moves on. |
| `rotate-m/h/d` | Like round-robin, but each host is used for the given duration before advancing. |


#### Max Retry Strategy


Controls self-destruct behavior when all HTTP hosts become unreachable. Syntax: `exit-[max]-[increase]-[duration][m/h/d]`.


- `max` — consecutive failures before Beacon exits
- `increase` — consecutive failures before Beacon increases its sleep time
- `duration` — new sleep time in minutes, hours, or days

Example: `exit-50-25-1h` increases sleep to 1 hour after 25 failures, then exits at 50.


#### DNS Listener Configuration


![DNS listener configuration](../images/dns-listener.png)

DNS listeners require NS record delegation so the Team Server is authoritative for one or more subdomains. Example DNS records for the domain `c2domain.com`:


| Name | Type | Data |
| --- | --- | --- |
| `@` | A | `[team-server-ip]` |
| `ns1` | A | `[team-server-ip]` |
| `beacon` | NS | `ns1.c2domain.com.` |


Beacon performs DNS lookups like `[c2data].beacon.c2domain.com`, which resolve through the Internet's DNS infrastructure to the Team Server.


DNS Beacons do not transmit metadata on initial check-in due to limited bandwidth. They appear as unknown "ghost" sessions with a black monitor icon until explicitly tasked.


```bash
# Force a DNS Beacon to send its metadata
checkin
```


### Peer-to-Peer (P2P) Listeners


P2P listeners do not communicate with the Team Server directly. Instead, they chain Beacons together in parent/child relationships, routing traffic through an egress Beacon. P2P listeners serve two purposes:

1. Reduce the number of hosts talking out to the Team Server (less external traffic = less chance of detection)
2. Reach machines that cannot communicate outside the network due to firewall rules or network segmentation


| Listener | Configuration | Notes |
| --- | --- | --- |
| **SMB** | Named pipe name (default: `msagent_##`, where `##` is random hex) | Must not clash with existing pipe names on the target. |
| **TCP** | Port number and bind address | Bind to `0.0.0.0` for lateral movement; `127.0.0.1` for local privilege escalation. |

![SMB listener configuration](../images/smb-listener.png)

![TCP listener configuration](../images/tcp-listener.png)


P2P Beacons must be linked to an egress Beacon after execution:


```bash
# Link an SMB Beacon
link [target] [pipe-name]

# Connect to a TCP Beacon
connect [target-ip] [port]
```


### Pivot Listeners


A pivot listener works in reverse compared to standard P2P: an existing Beacon binds and listens on a port, and a new Beacon payload initiates the connection to it. This is useful when the new payload cannot bind a port itself (e.g., due to firewall restrictions on the target).


Create a pivot listener by right-clicking a Beacon and selecting `Pivoting > Listener`. The payload type is `beacon_reverse_tcp`.


```bash
# Verify the port is listening
netstat -ano | findstr [port]
```


To remove a pivot listener, go to `Cobalt Strike > Listeners`, highlight it, and click Remove.


---


## Payload Generation


Beacon payloads are generated from the `Payloads` menu in the Cobalt Strike client. The generation pipeline patches listener configuration into the Beacon DLL, enables options like syscalls, prepends the reflective loader (customizable via the `BEACON_RDLL_GENERATE` Aggressor hook), and outputs the result as raw shellcode or patches it into an artifact template.

![Payload Generator dialog](../images/payload-generator.png)

![MS Office Macro generator](../images/macro-generator.png)


### Payload Formats


| Format | Description |
| --- | --- |
| **HTML Application** (`.hta`) | HTML + VBScript. Methods: drop EXE stager to disk, PowerShell stager in memory, or VBA macro. x86 only. |
| **MS Office Macro** | VBA macro for pasting into a Word or Excel document. x86 and x64. |
| **Stager Payload Generator** | Source code output (C, C#, PowerShell, Python, VBA). No guardrails. |
| **Stageless Payload Generator** | Same as stager generator with additional exit function and syscall options. |
| **Windows Executable** | Pre-compiled EXE, Service EXE (for SCM), or DLL (exports for `rundll32`/`regsvr32`). Can be signed. |
| **Generate All Payloads** | Generates all stageless variants for every listener in x86 and x64. |


### Staged vs Stageless


| Attribute | Staged | Stageless |
| --- | --- | --- |
| **Size** | ~890 bytes | ~307 KB |
| **Encryption** | No Team Server public key; no metadata encryption | Embeds public key; encrypts metadata and per-session AES keys |
| **Memory** | RWX memory (no room for RW-to-RX flip) | Allocates RW, flips to RX before execution |
| **MITM Risk** | Susceptible to stage hijacking | Not susceptible; validates Team Server identity |
| **Guardrails** | Not supported | Supported (IP, username, hostname, domain) |


Prefer stageless payloads when size is not a constraint. Stagers use RWX memory (anomalous in most processes), lack server authentication, and do not support guardrails.


### Stageless Options


| Option | Values | Guidance |
| --- | --- | --- |
| **Exit Function** | `ExitProcess` (xprocess), `ExitThread` (xthread) | Use xthread when injected into an existing process. Use xprocess for a process you launched. |
| **Syscalls** | `Direct`, `Indirect` | Direct calls `Nt*` functions directly. Indirect jumps to the appropriate instruction within the `Nt*` function in `ntdll.dll`. |


---


## Reflective Loaders


Beacon is a DLL paired with a reflective loader that maps it into memory without using the standard Windows loader (`LoadLibrary`). Two loader styles exist:


| Loader | Origin | Characteristics |
| --- | --- | --- |
| **Stomped (Legacy)** | Stephen Fewer's ReflectiveLoader | DLL exports `ReflectiveLoader`. A shellcode stub overwrites the DOS header to jump to the loader. Requires the PE to export its loading function. |
| **Prepended (4.11+)** | DoublePulsar (NSA/Shadow Brokers) | Loader is prepended to the PE. No DOS header modification, no export requirement. Supports encoding, encryption, and compression of the PE payload. |


![Stomped vs prepended reflective loader layout](../images/reflective-loader-layout.png)

![Reflective DLL loading process](../images/reflective-dll-loading.png)

The prepended loader is more stealthy: no shellcode in the DOS header, no export requirement, and the PE can be obfuscated arbitrarily.


---


## Interacting with Beacon


New sessions appear in the Event Log and in either the table or graph view. Double-click a session or right-click and select **Interact** to open a Beacon console tab.


### Session Metadata


| Column | Description |
| --- | --- |
| `external` | External IP resolved by the Cobalt Strike web server. |
| `internal` | Internal IP of the host. |
| `listener` | Name of the egress listener. |
| `user` | Username. Asterisk (*) appended for high-integrity sessions. |
| `computer` | Hostname. |
| `process` | Hosting process name. |
| `pid` | Process ID. |
| `arch` | x64 or x86. |
| `last` | Time since last check-in. |
| `sleep` | Current sleep interval. |


Blue monitor icon = medium integrity (standard user). Red monitor icon with asterisk = high integrity (local admin/SYSTEM). Black monitor icon = DNS ghost session.


### Basic Commands


```bash
# List available commands
help

# Get help for a specific command
help [command]

# Check current user context
getuid

# Change sleep interval (seconds) and jitter (percentage)
sleep [seconds] [jitter]

# Interactive mode (immediate check-in)
sleep 0

# Clear the pending job queue
clear

# Exit and remove the Beacon
exit
```


Commands are queued and execute on the next check-in. With a 60-second sleep, there is a delay between issuing a command and receiving output. Use `sleep 0` (interactive mode) sparingly — it generates constant traffic.


### Session Graph View


The graph view visualizes the relationship between egress and P2P Beacons.


| Line Style | Protocol |
| --- | --- |
| Dashed green | HTTP/HTTPS |
| Dashed yellow | DNS |
| Solid yellow | SMB |
| Solid green | TCP |


The firewall icon with a dashed line represents egress Beacons communicating with the Team Server. Solid lines represent P2P links between Beacons.


---


## Malleable C2 Profiles


Malleable C2 profiles control Beacon's network indicators and in-memory characteristics. They define HTTP traffic patterns (URLs, headers, cookies, body format, metadata encoding), process injection behavior, and memory allocation strategies. Traffic can be shaped to impersonate legitimate services.


### Key Profile Blocks


| Block | Purpose |
| --- | --- |
| `http-get` | Defines indicators for GET requests (task retrieval). |
| `http-post` | Defines indicators for POST requests (result submission). |
| `set uri` | URI path. Requests to non-matching URIs return 404. |
| `client > metadata` | Beacon identity data, transformed and placed in a parameter, header, or cookie. |
| `server > output` | Team Server response formatting. |
| `stage` | In-memory evasion: sleep masking, PE header stomping, import obfuscation, module stomping. |
| `process-inject` | Remote injection configuration: allocation type, execution methods, RWX avoidance. |


### Profile Validation


Always validate a profile before loading it:

```bash
./c2lint [profile-name].profile
```

A malformed profile crashes the Team Server on startup.


### OPSEC Considerations


- Set `host_stage` to `false` — an exposed staging endpoint reveals the full Beacon payload to anyone who connects.
- Verify Beacon traffic with Wireshark after deployment to confirm no default Cobalt Strike indicators appear.
- Use valid SSL certificates on HTTPS listeners (Let's Encrypt or purchased certs on categorized domains).
- Set realistic `sleeptime` and `jitter` values — `45000` ms with `33%` jitter is a reasonable starting point.


---


## Beacon Object Files (BOFs)


Beacon Object Files execute compiled C code directly inside the Beacon process, avoiding the fork-and-run pattern used by commands like `powershell`, `powerpick`, and `execute-assembly`. Fork-and-run spawns a sacrificial process and injects into it, which EDR products monitor heavily. BOFs run inline, producing fewer artifacts.


The trade-off: an unstable BOF crashes the hosting Beacon process.


### Internal APIs


| API / Macro | Purpose |
| --- | --- |
| `BeaconPrintf` | Send formatted output to the operator console. |
| `BeaconDataParse` | Initialize the argument parser for packed arguments. |
| `BeaconDataExtract` | Extract a value from packed arguments. |
| `DFR(LIB, Func)` | Dynamic Function Resolution — resolve API calls at runtime instead of import table. |
| `DFR_LOCAL(LIB, Func)` | DFR scoped to a single function. |


### Argument Packing


BOF arguments use a packed binary format created by `bof_pack` in Aggressor:


| Format | Type | Unpack With |
| --- | --- | --- |
| `z` | Zero-terminated string | `BeaconDataExtract` |
| `Z` | Zero-terminated wide string | `BeaconDataExtract` |
| `i` | Integer (4 bytes) | `BeaconDataInt` |
| `s` | Short (2 bytes) | `BeaconDataShort` |
| `b` | Binary blob (length-prefixed) | `BeaconDataExtract` |


### Usage


```bash
# Execute a BOF inline
inline-execute C:\Tools\bofs\x64\Release\demo.x64.o

# With packed arguments from Aggressor
$args = bof_pack($1, "zz", $2, $3);
beacon_inline_execute($1, $bof, "go", $args);
```


---


## Aggressor Script


Aggressor Script is Cobalt Strike's scripting language (based on Sleep) for automating workflows, registering custom commands, and integrating external tools. Scripts are loaded via `Cobalt Strike > Script Manager`.


### Registering Custom Lateral Movement


New techniques can be added to the `jump` and `remote-exec` commands:


```bash
# Register a custom jump technique
beacon_remote_exploit_register("dcom", "x64", "Use DCOM to run a Beacon payload", &invoke_dcom);

# Inside the callback, acknowledge with ATT&CK mapping
btask($1, "Tasked Beacon to run " . listener_describe($3) . " on $2 via DCOM", "T1021");

# Generate payload and upload
$payload = artifact_payload($3, "exe", "x64");
bupload_raw($1, "\\\\ $+ $2 $+ \\C$\\Windows\\Temp\\beacon.exe", $payload);
```


---


## Mimikatz Kit


The Mimikatz Kit allows you to bring updated Mimikatz builds into Cobalt Strike, replacing the bundled version which may be too old for newer Windows versions.


| Build Variant | Description |
| --- | --- |
| **max** | Complete Mimikatz codebase. Requires CS 4.6+ (1 MB limit removed). |
| **full** | Stripped-down version to fit under the legacy 1 MB limit. |
| **chrome** | Contains code for the `chromedump` command (`dpapi::chrome`). |


```bash
# Build the Mimikatz Kit
cd /opt/cobaltstrike/arsenal-kit/kits/mimikatz
./build.sh /opt/cobaltstrike/mimikatz
```

Load `mimikatz.cna` via Script Manager to replace the default build.
