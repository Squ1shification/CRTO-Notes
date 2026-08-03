# External Reconnaissance


External reconnaissance is the first operational phase of a red team engagement. Before making any contact with the target, the operator gathers as much information as possible about the organization's external footprint — domains, email addresses, employees, technologies, and exposed services. The goal is to build a target profile that informs the initial compromise strategy, identifying the most promising entry points with the lowest risk of detection.


---


## Passive vs Active Reconnaissance


Reconnaissance techniques fall into two categories based on whether they generate traffic visible to the target.


| Type | Description | Detection Risk |
| --- | --- | --- |
| **Passive** | Uses publicly available data sources — no direct interaction with target infrastructure | None — the target cannot distinguish your queries from normal internet background noise |
| **Active** | Directly queries target systems — port scans, directory brute-forcing, vulnerability scanning | Moderate to high — generates logs and may trigger IDS/IPS alerts |


Red team engagements prioritize passive reconnaissance. Active reconnaissance is used selectively and only when the information cannot be obtained passively.


---


## DNS Reconnaissance


DNS records reveal the structure of the target's external infrastructure: mail servers, web applications, VPN gateways, cloud services, and sometimes internal hostnames that leak through misconfigured records.


### Record Types


| Record | Purpose | Offensive Value |
| --- | --- | --- |
| A / AAAA | Maps hostname to IP | Identifies hosting infrastructure, cloud vs on-prem |
| MX | Mail exchange servers | Identifies email infrastructure (Exchange, O365, Google Workspace) |
| NS | Authoritative nameservers | Identifies DNS hosting, potential zone transfer targets |
| TXT | Arbitrary text (SPF, DKIM, DMARC, domain verification) | SPF records reveal allowed sending IPs; verification records reveal cloud services in use |
| CNAME | Canonical name alias | Identifies CDN usage, cloud services, potential subdomain takeover targets |
| SRV | Service location records | May reveal internal service names if improperly scoped |
| SOA | Start of authority | Reveals primary nameserver and admin contact |


### Tools and Techniques


```bash
# Basic DNS queries
dig [domain] ANY
dig [domain] MX
dig [domain] TXT
dig [domain] NS

# Attempt a zone transfer (rarely succeeds on properly configured servers)
dig axfr [domain] @[nameserver]

# Reverse DNS lookup
dig -x [ip-address]

# Using nslookup for Windows environments
nslookup -type=any [domain]
nslookup -type=mx [domain]
```


### SPF Record Analysis


SPF (Sender Policy Framework) records list the IP addresses and services authorized to send email on behalf of a domain. Parsing these reveals the organization's email infrastructure:


```bash
dig [domain] TXT | grep "v=spf1"
```


Common SPF includes and their meaning:

- `include:spf.protection.outlook.com` — Microsoft 365
- `include:_spf.google.com` — Google Workspace
- `include:amazonses.com` — AWS SES
- `ip4:x.x.x.x` — on-premise mail servers


---


## Subdomain Discovery


Subdomains expose the breadth of an organization's external services. Each subdomain is a potential entry point — a forgotten staging environment, an unpatched application, or a service with weak authentication.


### Certificate Transparency Logs


Certificate Transparency (CT) is a framework that requires Certificate Authorities to publicly log every certificate they issue. These logs are searchable and reveal all domains and subdomains for which certificates have been issued.


```bash
# Query crt.sh for certificates issued to a domain
curl -s "https://crt.sh/?q=%25.[domain]&output=json" | jq -r '.[].name_value' | sort -u

# Amass passive enumeration (queries multiple data sources)
amass enum -passive -d [domain]
```


### DNS Brute-Forcing


When passive sources are insufficient, brute-force common subdomain names against the target domain:


```bash
# Using gobuster
gobuster dns -d [domain] -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -t 50

# Using dnsx for resolution verification
cat subdomains.txt | dnsx -silent -a -resp
```


### Subdomain Takeover


A subdomain pointing to a decommissioned cloud resource (S3 bucket, Azure web app, Heroku instance, GitHub Pages) can be claimed by an attacker. The CNAME record still exists, but the underlying resource has been released.


```bash
# Check for dangling CNAMEs
dig CNAME [subdomain].[domain]
# If the CNAME target returns NXDOMAIN or a generic cloud error page, the subdomain may be claimable
```


---


## Email Harvesting


Email addresses are critical for phishing campaigns. Knowing the email format (`first.last@domain`, `flast@domain`, `firstl@domain`) lets you generate valid addresses from employee names found through OSINT.


### Sources


| Source | Method |
| --- | --- |
| LinkedIn | Employee names, job titles, department structure. Search by company name and filter by current employees. |
| Hunter.io | Email format detection, verified email addresses. Reveals the organization's naming convention. |
| Phonebook.cz | Comprehensive email and domain search using data from public sources. |
| Google Dorks | `site:domain.com "@domain.com"` or `"@domain.com" filetype:pdf` to find emails in published documents. |
| GitHub | Search for commits, issues, and README files containing `@domain.com`. Developers often expose their corporate email in public repositories. |
| SEC Filings / Annual Reports | Public companies disclose executive names and sometimes contact information. |


### Generating Address Lists


Once the email format is identified, generate a full list from harvested employee names:


```bash
# Example: if format is first.last@domain.com
# namemash.py takes a list of "First Last" names and outputs all common permutations
python3 namemash.py names.txt > emails.txt
```


---


## Technology Stack Identification


Understanding what technologies the target runs helps select appropriate payloads and exploitation techniques.


### Web Technologies


```bash
# Wappalyzer-style fingerprinting from the command line
whatweb [target-url]

# Check HTTP response headers for server information
curl -sI https://[target] | grep -i "server\|x-powered-by\|x-aspnet-version"
```


Common headers and their meaning:

- `Server: Microsoft-IIS/10.0` — Windows Server running IIS
- `X-Powered-By: ASP.NET` — .NET application stack (likely AD-integrated)
- `X-AspNet-Version` — specific .NET framework version
- `Server: nginx` — reverse proxy, possibly fronting a different backend


### VPN and Remote Access


Identify VPN and remote access portals that may be vulnerable to password spraying or credential stuffing:

- Citrix Gateway / NetScaler
- Pulse Secure / Ivanti Connect Secure
- GlobalProtect (Palo Alto)
- Cisco AnyConnect
- Microsoft Remote Desktop Gateway
- VMware Horizon


These endpoints often support username enumeration through error message differences and may not enforce MFA for all authentication methods.


### Cloud Services


Determine which cloud services the organization uses:


```bash
# Check for Azure AD / Microsoft 365
curl -s "https://login.microsoftonline.com/[domain]/.well-known/openid-configuration" | jq .

# Check for AWS services
dig [domain] TXT | grep -i "amazonses\|aws"

# Check for Google Workspace
dig [domain] MX | grep -i "google"
```


---


## Breach Data and Credential Leaks


Previously leaked credentials provide a shortcut to initial access. If employees reuse passwords across personal and corporate accounts, a credential from a third-party breach may work against the corporate VPN, OWA, or other external services.


### Sources


| Source | Description |
| --- | --- |
| Have I Been Pwned | Check if corporate email addresses appear in known breaches (API available). |
| DeHashed | Searchable breach database with cleartext and hashed passwords. |
| IntelX | Intelligence search engine indexing paste sites, breach data, and dark web content. |
| Combo Lists | Aggregated credential dumps circulated on forums. |


### Operational Considerations


- Test leaked credentials against external services (OWA, VPN) during business hours to blend with normal authentication traffic.
- Check the breach date — credentials from recent breaches are more likely to still be valid.
- Combine with password spraying: if the organization has a password policy that forces changes every 90 days, credentials from breaches older than that window are likely expired.
- Account lockout awareness — even with valid credentials, failed attempts from testing variations may lock the account.


---


## Social Media and OSINT


Social media provides operational intelligence that goes beyond email addresses and names.


### LinkedIn


LinkedIn is the most valuable OSINT source for corporate environments:

- **Organization chart** — identify reporting structures, department names, and team sizes
- **Technology keywords** — job postings and employee profiles mention specific technologies ("experience with CrowdStrike", "Azure AD administration", "Palo Alto firewall management")
- **Recent hires** — new employees may not have completed security awareness training and could be more susceptible to social engineering
- **Security team composition** — knowing the size and specialization of the security team helps gauge the organization's detection capabilities


### Public Code Repositories


Developers frequently commit sensitive information to public repositories:


```bash
# Search GitHub for secrets associated with the target domain
# Use tools like truffleHog or GitDorker
trufflehog github --org=[target-org] --only-verified

# Manual GitHub dorks
# Search for: password, secret, api_key, token, connectionstring + domain name
```


Common findings include API keys, database connection strings, internal URLs, cloud credentials, and infrastructure documentation.


---


## Mapping the Attack Surface


After collecting reconnaissance data, consolidate findings into an attack surface map that informs the initial compromise strategy:


1. **External services** — list all internet-facing applications, their technologies, and authentication mechanisms
2. **Email infrastructure** — identify the email platform, security controls (SPF, DKIM, DMARC strictness), and whether the organization uses an email gateway
3. **VPN/remote access** — document all remote access portals and whether they support MFA
4. **Cloud presence** — identify Azure AD, AWS, GCP usage and any federated authentication
5. **Employee list** — compiled names, email addresses, and roles
6. **Credential exposure** — any leaked credentials found in breach data
7. **Technology stack** — security products in use (EDR vendor, email gateway, WAF)


This map drives the decision between phishing (if email security is weak), password spraying (if MFA is not universally enforced), or exploiting an exposed application (if a vulnerable service is identified).


---


## OPSEC Considerations


- Use a VPN or cloud-hosted browser for all active reconnaissance to avoid exposing your source IP.
- Query rate-limit sensitive services (LinkedIn, Hunter.io) slowly to avoid triggering abuse protections.
- Never run vulnerability scanners or port scanners against target infrastructure without explicit authorization in the rules of engagement.
- Passive reconnaissance through public data sources requires no authorization and generates no alerts, making it the safest starting point.
- Document all findings with timestamps — reconnaissance data has a shelf life, and the attack surface changes continuously.
