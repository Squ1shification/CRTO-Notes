# Getting Started


Red Team Operations (RTO) by Zero-Point Security is a course built around adversary simulation using Cobalt Strike as the primary command and control framework. The goal is not to find vulnerabilities in the traditional sense, but to simulate a realistic threat actor operating inside an enterprise Active Directory environment. Every technique in the course follows the full attack lifecycle, from initial compromise through domain dominance and data exfiltration, with a constant emphasis on operational security.


---


## Red Teaming vs Penetration Testing


Red teaming and penetration testing share tools and techniques, but they serve fundamentally different purposes. Understanding the distinction is critical because it shapes how you operate, what you prioritize, and how you measure success.


| Attribute | Penetration Test | Red Team Engagement |
| --- | --- | --- |
| **Objective** | Find as many vulnerabilities as possible within a defined scope | Test the organization's detection and response capabilities against a realistic threat |
| **Scope** | Narrow and well-defined (specific applications, IP ranges, or systems) | Broad, often the entire organization including people and processes |
| **Duration** | Days to weeks | Weeks to months |
| **Stealth** | Not a primary concern — thoroughness is prioritized | Critical — getting caught means the engagement's objectives may fail |
| **Defenders** | Usually aware the test is happening | Often unaware (purple team exercises are the exception) |
| **Reporting** | Vulnerability list with severity ratings | Narrative-driven report showing attack chain, dwell time, detection gaps |
| **Success Metric** | Number and severity of findings | Whether defenders detected the intrusion, how long it took, what damage was simulated |


A penetration tester who finds SQL injection on a web app has done their job. A red team operator who gets caught doing the same thing has potentially failed — the goal was to test whether the SOC would notice, not to prove the vulnerability exists.


---


## Operational Security (OPSEC)


OPSEC is the discipline of denying an adversary (in this case, the blue team) the information they need to detect and respond to your activities. Every action an operator takes generates indicators — network traffic, process creation events, file writes, authentication logs — and the goal is to minimize, blend, or eliminate those indicators.


The five-step OPSEC process applies directly to red team operations:


1. **Identify critical information** — what data, if observed by defenders, reveals your presence or intent (C2 traffic patterns, tool signatures, credential access events)
2. **Analyze the threat** — understand what the blue team monitors, what detection rules exist, and what their response playbooks look like
3. **Analyze vulnerabilities** — identify gaps in your own tradecraft that could expose your operation (default Cobalt Strike profiles, noisy enumeration, predictable persistence)
4. **Assess risk** — determine the probability and impact of each vulnerability being exploited by defenders
5. **Apply countermeasures** — modify your tradecraft to address the highest-risk vulnerabilities (custom C2 profiles, sleep jitter, process injection into legitimate processes)


### Practical OPSEC Principles


- **Blend with normal traffic** — C2 communications should mimic legitimate protocols and services. A Beacon calling home every 60 seconds with no jitter on a non-standard port is trivially detectable. Adding jitter, using standard HTTP/S ports, and shaping traffic with Malleable C2 profiles makes detection significantly harder.
- **Minimize footprint** — avoid dropping files to disk when possible. In-memory execution, BOFs, and fork-and-run with expendable processes reduce the artifacts left behind.
- **Use appropriate sleep times** — interactive mode (`sleep 0`) is useful for time-sensitive operations but generates constant traffic. Use longer sleep intervals for long-haul Beacons and shorter intervals only when actively working.
- **Separate infrastructure by function** — use dedicated team servers for initial access, post-exploitation, and persistence. If one channel is burned, the others survive.
- **Know when to stop** — if an action would generate a high-confidence alert and the operation's value doesn't justify the risk, don't do it. Restraint is a skill.


---


## The Attack Lifecycle


Red team operations follow a structured attack lifecycle. Each phase builds on the previous one, and the cycle often repeats as new access and information are obtained.


### Reconnaissance


Gather information about the target organization before making contact. This includes passive OSINT (social media, DNS records, certificate transparency logs, job postings, breach data) and active reconnaissance (port scanning, service enumeration, identifying external-facing applications). The goal is to understand the attack surface and identify the most promising entry points.


### Initial Compromise


Gain a foothold inside the target network. Common vectors include phishing (with HTML smuggling, ISO containers, or Office macros as delivery mechanisms), password spraying against external services like OWA or VPN portals, and exploiting public-facing applications. The deliverable from this phase is an active Beacon session on a host inside the network.


### Host Reconnaissance


Once on a host, enumerate the local environment: running processes, installed software, local users and groups, network connections, and security controls. Identify what AV/EDR is running, whether the host is domain-joined, and what privileges your current context has.


### Host Persistence


Establish a mechanism to survive reboots and maintain access to the compromised host. Non-elevated persistence uses registry run keys, scheduled tasks in the user context, or COM object hijacking. Elevated persistence (after privilege escalation) can use services, WMI event subscriptions, or DLL hijacking in system directories.


### Host Privilege Escalation


Elevate from a standard user to local administrator or SYSTEM on the compromised host. Techniques include service misconfigurations, unquoted service paths, UAC bypass, token impersonation, and exploiting writable paths in the service binary search order.


### Credential Theft


Extract credentials from the compromised host. This includes LSASS memory dumps, SAM database extraction, cached domain credentials, DPAPI secrets, and Kerberos tickets. Credential theft enables lateral movement and is one of the most critical phases.


### Domain Reconnaissance


Enumerate the Active Directory environment: users, groups, computers, trusts, ACLs, GPOs, and certificate services. Tools like SharpHound (for BloodHound), ADSearch, and the AD PowerShell module map the domain and identify attack paths toward high-value targets like Domain Admins, the KRBTGT account, and cross-trust relationships.


### Lateral Movement


Move from the compromised host to other systems in the network using stolen credentials or tokens. Techniques include PsExec, WMI, WinRM, DCOM, and Cobalt Strike's built-in `jump` and `remote-exec` commands. Each technique has different OPSEC characteristics — some create services, others use existing management interfaces.


### Domain Dominance


Achieve persistent, unrestricted access to the entire domain or forest. Golden tickets, diamond tickets, DCSync, and certificate authority compromise are the primary mechanisms. Domain dominance is the endgame for most red team engagements targeting Active Directory.


### Data Hunting and Exfiltration


Locate and extract the target data defined in the engagement's rules of engagement. This might be specific documents, database contents, source code, or credentials for critical systems. The exfiltration method should match the engagement's stealth requirements.


---


## Assumed Breach


Many red team engagements operate under an **assumed breach** model. Instead of spending engagement time on initial access (which may take days or weeks of phishing and social engineering), the engagement begins with a foothold already established inside the network. This model directly tests the organization's ability to detect and respond to an attacker who has already bypassed the perimeter.


Assumed breach engagements typically begin with:

- A domain user credential or session on a workstation
- No local administrator privileges
- Standard enterprise security controls in place (AV, EDR, logging, network segmentation)


The operator must escalate privileges, move laterally, and achieve objectives using only the access and information available from that initial foothold.


---


## Cobalt Strike Overview


Cobalt Strike is a commercial adversary simulation platform built around a post-exploitation agent called Beacon. It provides the infrastructure and tooling to run realistic red team operations from initial compromise through domain dominance.


### Core Components


| Component | Function |
| --- | --- |
| **Team Server** | Linux-based backend that manages Beacons, stores engagement data, and serves as the C2 hub. All operator actions and Beacon outputs are logged here. |
| **Client** | Java-based GUI that connects to one or more team servers. Operators interact with Beacons, manage listeners, and generate payloads through the client. |
| **Beacon** | The post-exploitation agent deployed to target systems. Implemented as a Windows DLL that can be packaged as an EXE, DLL, shellcode, or PowerShell script. Beacons communicate with the team server to receive tasks and return results. |
| **Malleable C2** | A domain-specific language for customizing Beacon's network and in-memory indicators. Profiles control HTTP traffic patterns, process injection behavior, and memory characteristics. |


### Why Cobalt Strike


Cobalt Strike occupies a unique position in the red team tooling landscape. Its detection footprint is well-understood by both attackers and defenders, making it an ideal training platform. The techniques learned with Cobalt Strike transfer directly to other C2 frameworks (Sliver, Mythic, Havoc, Brute Ratel) and to custom tooling. The framework's extensibility through Aggressor Script, Beacon Object Files, and kit customization means operators can adapt it to match specific threat actor profiles.


---


## Engagement Planning


Before any technical work begins, a red team engagement requires careful planning and documentation.


### Rules of Engagement (RoE)


The RoE define what the red team can and cannot do during the engagement. They specify:

- In-scope systems, networks, and personnel
- Out-of-scope systems (production databases, medical devices, safety-critical infrastructure)
- Allowed techniques and any restrictions (no social engineering, no physical access, no denial of service)
- Communication protocols with the white team (trusted contacts who can authorize emergency actions)
- Data handling requirements for any sensitive information accessed during the engagement


### Threat Profile


The engagement may target a specific threat actor profile. This means using the same TTPs, tools, and infrastructure patterns associated with that actor. APT29 operates differently from FIN7 — the red team should match the profile to provide the most relevant test of the organization's defenses.


### Infrastructure Setup


Red team infrastructure should be provisioned before the engagement begins:

- **Team servers** — dedicated Linux VMs for C2, separated by function (short-haul, long-haul, staging)
- **Redirectors** — intermediate hosts that proxy traffic between Beacons and team servers, hiding the true C2 infrastructure
- **Domains and certificates** — categorized domains with valid SSL certificates for HTTPS listeners
- **Malleable C2 profiles** — customized to match the target threat profile and blend with the target's legitimate traffic patterns


---


## Summary


The CRTO course teaches red team operations as a discipline, not just a collection of techniques. OPSEC, the attack lifecycle, and infrastructure design are as important as the individual exploitation steps. Cobalt Strike serves as the vehicle for learning these concepts, but the principles apply universally to adversary simulation regardless of the specific tools used.
