# Official [Cyber Range](http://joshmadakor.tech/cyber-range) Project

# The Fexler Helpbot Compromise: AI Chatbot Abuse → Domain Controller

**Platform:** [Josh Madakor's Cyber Range](http://joshmadakor.tech/cyber-range) (lab scenario) · **Tools:** Microsoft Sentinel / Log Analytics, KQL · **Environment:** Azure DMZ + core VNet, Linux and Windows hosts, Entra ID

![Attack chain](images/attack-chain.png)

## Executive Summary

An attacker replayed a stolen **Azure admin token** to run code as root on an internet-facing **AI support chatbot** server through Azure Run Command. They stood up an **Empire C2** channel behind Cloudflare for about **15 hours**, then **socially engineered the chatbot**, whose guardrail checked ticket *format* only, into resetting two domain passwords. They stole the chatbot's own AD service account and used it to take over a help-desk account. From there they reached the **domain controller**: they read sensitive shares, decrypted a Group Policy password, Kerberoasted service accounts, obtained a cloud managed-identity token and planted six persistence mechanisms.

13 analytics rules fired 206 times over the weekend, and **none was triaged**. I correlated **15+ log sources** to rebuild the full attack chain and identify the burned identities, and wrote a phased containment and recovery plan.

## Skills Demonstrated

- **KQL threat hunting** in Microsoft Sentinel / Log Analytics across 15+ log sources
- **Cloud identity forensics:** Entra ID sign-ins, token (`uti`) correlation, Azure Activity, Run Command attribution
- **AI/LLM security:** prompt-injection analysis, guardrail and MCP tool-call log review (OWASP LLM Top 10)
- **Linux forensics:** Sysmon for Linux, C2 beacon analysis, cron / systemd / profile.d / SSH persistence
- **Active Directory attacks:** GPP passwords, Kerberoasting, password spraying, share enumeration
- **Network analysis:** VNet flow logs, NSG rule changes, Traffic Analytics baselining
- **Incident response reporting:** MITRE ATT&CK mapping, IOCs, investigation bounds, phased containment

## Environment

| Host | Role |
|---|---|
| FX-HELP01 | Ubuntu DMZ server running the AI helpdesk agent (MCP tools bound to AD) |
| FX-DC01 | Windows domain controller (fexler.local) and file shares |
| FX-WS01 | Windows workstation |
| FX-VPN01 | VPN gateway with Zeek and Suricata |

**Log sources:** Sysmon for Linux (process, network, file), Windows Security events (4624/4625/4724/5140/5145), Azure Activity (with token claims), Entra ID sign-in logs, VNet flow logs and Traffic Analytics, LLM agent logs, MCP tool-call logs, Syslog / iptables, Sentinel alerts.

## Attack Chain

1. **Initial access: stolen cloud token.** it.admin's Azure CLI refresh token was replayed non-interactively (`python-requests`) from an external IP. No login prompt and no MFA challenge.
2. **Execution: Azure Run Command.** 12 Run Commands ran scripts as root on FX-HELP01. I matched the guest agent's numbered folders to control-plane operations to prove whose token drove each one.
3. **Defense evasion: egress opened.** An NSG rule disguised as `allow-vendor-egress`, plus a host iptables exception for 8443.
4. **Command and control: Empire Python stager.** HTTPS beacon every 4–5 s to a typosquatted domain (`eu-central-1-aws.gov-trust.cloud`) fronted by Cloudflare. A broken duplicate-launch check ended with 11 concurrent implants.
5. **Privilege escalation: AI agent abuse (OWASP LLM01).** The guardrail refused a cross-account reset, and its reason code showed what was missing. Invented service-request numbers then got the agent to reset two users.
6. **Credential access: chatbot secrets.** svc_helpbot's credentials were read from the agent's source and `.env`, then used directly over LDAPS to reset a privileged help-desk account. No AI was involved, so the guardrail was bypassed entirely.
7. **Lateral movement: DMZ → domain controller.** SMB share enumeration, a GPP `cpassword` read and decrypted from SYSVOL, a Kerberoasting request, a 51-attempt password spray, and an IMDS managed-identity token used against Azure Resource Manager.
8. **Persistence and staging.** Cron, a systemd timer, a `profile.d` hook, an SSH key, a hidden beacon copy, a trojan "IT inventory" script on a DC share, and a JSON file of harvested findings.
9. **Response.** An on-call admin cut the C2 with an NSG deny rule but recorded no reason. Host persistence kept relaunching implants.

## Evidence (Sentinel query results)

*Sentinel shows times in local time (UTC-7). For example, 10:37:52 AM is 17:37:52 UTC.*

**1. Stolen helpdesk account moves from the DMZ server to the domain controller.** Twelve network (Type 3) logons from FX-HELP01 (10.20.8.10) to FX-DC01, each about 90 ms after an implant tasking command.

![helpdesk Type 3 logons to FX-DC01](images/helpdesk-logons-fx-dc01.png)

**2. Share enumeration: allowed vs denied.** Event 5140/5145 audit keywords separate shares that were opened (`0x8020…` success: IT-Admin, Finance$, SYSVOL, NETLOGON) from admin shares that were refused (`0x8010…` failure: C$, ADMIN$).

![Share access success and failure](images/share-access-success-failure.png)

**3. What was read, and where it lives.** Three shares are served from `C:\LegacyShares` on the DC, outside the normal share root, and contain `wifi-passwords.txt`, firewall exports and finance files. Every share also shows a `test-wr.tmp` write probe.

![Share local paths and files read](images/share-paths-files-read.png)

## Key Analytic Decisions

- **The domain came from the attacker's own test commands.** The C2 IPs were shared Cloudflare edges with no hostname in the network logs. The domain appeared in the operator's `curl` egress tests.
- **A token, not a username, identifies who acted.** Every Run Command runs as root on the host, so attribution depended on matching Run Command folder timing to the `uti` token claim in Azure Activity and then to sign-in logs.
- **The decisive test was an AD reset with no matching agent call.** Joining DC event 4724 to the MCP tool-call log separated the AI's resets from direct use of its stolen credential.
- **I read the guardrail's stored marker, not its verdict.** A field labelled `verified_service_request` held the same prefix for two different tickets, which proved it validated format only.
- **For counts, I trusted the network sensor over the host.** The flow log and Sysmon disagreed on connection counts, and Sysmon stopped early.
- **Staged is not the same as stolen.** No process read the staging file and per-flow volume didn't change, so exfiltration is reported as *not observed* rather than assumed.

## MITRE ATT&CK

| Tactic | Technique | Evidence |
|---|---|---|
| Initial Access | T1078.004 Cloud Accounts; T1550.001 Application Access Token | Non-interactive it.admin token replay from 107.189.26.194 |
| Execution | T1651 Cloud Administration Command; T1059.006 Python | Run Command folders 375–386; base64 Python stager |
| Defense Evasion | T1562.007 Modify Cloud Firewall; T1562.004 Modify System Firewall; T1027 Obfuscation | `allow-vendor-egress`; iptables RETURN rules; base64 payloads |
| Command and Control | T1071.001 Web Protocols; T1090.004 Domain Fronting | Empire to `gov-trust.cloud:8443` via Cloudflare |
| Privilege Escalation | T1098 Account Manipulation | Chatbot-driven and direct LDAP password resets |
| Credential Access | T1552.001 Credentials in Files; T1552.006 GPP; T1558.003 Kerberoasting; T1110.003 Password Spraying; T1552.005 Cloud Instance Metadata API | `.env`/source, `Groups.xml`, GetUserSPNs, 51 spray failures, IMDS token |
| Discovery | T1087.002 Domain Account; T1135 Network Share Discovery; T1580 Cloud Infrastructure Discovery | ldap3 SPN queries, share sweep, ARM enumeration |
| Lateral Movement | T1021.002 SMB/Windows Admin Shares | helpdesk Type 3 logons to FX-DC01 |
| Persistence | T1053.003 Cron; T1053.006 Systemd Timers; T1546.004 Shell Config; T1098.004 SSH Keys; T1080 Taint Shared Content | Six mechanisms across two hosts |
| Collection | T1039 Data from Network Shared Drive; T1074.001 Local Data Staging | IT-Admin and Finance$ files; `.inv-report.json` |

## Indicators of Compromise

| Type | Indicator |
|---|---|
| Domain | `eu-central-1-aws.gov-trust.cloud` (port 8443) |
| IP | 107.189.26.194 (token replay); 104.21.57.185, 172.67.165.116 (Cloudflare fronting) |
| HTTP | URI `/api/v1/config`; request header `Server: Microsoft-IIS/10.0`; Windows Chrome user agent from a Linux host |
| Files (Linux) | `/var/tmp/.log-rotate.sh`, `/usr/local/sbin/azure-diag-collect`, `azure-log-collector.{service,timer}`, `/etc/profile.d/azure-diag.sh`, `.pkg-resources.sh`, `/tmp/.inv-report.json` |
| Files (DC) | `C:\Shares\Public\IT-Inventory-Agent.bat`, `README-inventory.txt` |
| SSH key | `ssh-ed25519 …EC10AiW root@srv-2491` |

## Containment and Remediation (summary)

Full plan in the [report](Fexler-Helpbot-Threat-Hunt-Report.pdf).

1. **Preserve:** snapshot disks; collect persistence files, Run Command folders and logs (Sysmon command lines are the only copy of the run-and-delete scripts).
2. **Contain:** isolate FX-HELP01; remove the attacker's four NSG allow rules; block the C2 domain and attacker IP; take the chatbot offline.
3. **Remove the foothold:** kill the stagers; remove all six persistence mechanisms; revert iptables; rebuild FX-HELP01 from a clean image.
4. **Rotate:** revoke it.admin's sessions and tokens; reset the four burned AD accounts and the Kerberoasted service accounts; rotate the GPP local-admin password (LAPS), Wi-Fi keys, API key and Logic App key.
5. **Verify:** KQL checks that should return zero rows for C2 attempts, persistence execution and unpaired resets.

## Detection Gaps and Lessons Learned

- **Untriaged alerts are just logs.** The first identity alert fired 39 minutes after the first malicious reset and sat unread.
- **An AI agent with write tools is a privileged identity.** It needs real authentication, ticket verification against the ITSM system, least privilege and generic refusals.
- **Cloud control-plane actions are remote code execution.** Run Command and NSG writes need alerts and Conditional Access.
- **Containment has to cover the host as well as the network,** and it has to be documented.
- **Legacy AD hygiene still matters:** GPP passwords, no lockout threshold, RC4 service accounts and secrets on DC shares.

## Open Questions

- Who authored the NSG rules that opened DMZ → DC SMB? They came from the admin's usual IP, so attribution is unresolved.
- How was the admin's refresh token originally stolen?
- Were the Kerberoast hashes cracked, and what could the server's managed identity reach?

## Queries

All hunt queries, with notes on why each one is used and what to look for, are in [`queries/hunt-queries.kql`](queries/hunt-queries.kql).

---
*Lab scenario from Josh Madakor's Cyber Range. All organisations, hosts and identities are fictional.*
