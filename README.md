# PHP2Shell — The Hartwell Breach

**Original completion: November 13, 2026 (on time)** · **Second pass: December 24, 2026**  
**18/18 flags · 1,750/1,750 original points · 8/8 sections**

[**Read the final hunt report and KQL checks**](hunt-report.md) · [Visual investigation timeline](investigation-timeline.md)

![Seven Microsoft Sentinel tables covering web requests, endpoint activity, system events and authentication on one Debian server over 12 hours](assets/hartwell-sentinel.webp)

## What I investigated

A simulated Linux/WordPress server compromise. I used KQL in Microsoft Defender XDR Advanced Hunting and Azure Log Analytics (Sentinel) to compare Apache access and error logs, Sysmon for Linux process events, enriched HTTP headers and system logs. I followed the attack from reconnaissance and suspected PHP exploitation to webshell command execution, attempts to retrieve credentials, interference with monitoring and attempted cron persistence. I also investigated possible exfiltration over the webshell's HTTP channel and checked for signs of lateral movement.

**What made the second pass different:** I wasn't just trying to find the answers again. I questioned a timestamp, expanded the investigation window and found 26 earlier webshell-related requests. I worked on connecting evidence across log sources, applying Security+ concepts like least privilege and defense in depth, and separating what the records showed from what I assumed. AI helped me refine queries and understand unfamiliar Linux and forensic concepts.

**Skills practiced:** Linux process and service analysis · Apache and WordPress logs · Microsoft Defender XDR Advanced Hunting · Microsoft Sentinel / Azure Log Analytics · KQL · Sysmon for Linux · HTTP analysis · MITRE ATT&CK · Threat hunting and incident scoping.

This is a cyber range training project, not a production incident. [View the attack path, evidence timeline and what limited the attacker](investigation-timeline.md).

[Case questions](#case-questions) · [Log guide](#log-guide) · [Review method](#review-method) · [Extended investigation](#extended-investigation--outside-official-scope) · [Network mapping](#section-4--network-mapping)

![High severity lab alert on debian13. Seven Microsoft Sentinel tables cover 23 October 2026 from 04:00 to 16:00 UTC.](assets/hartwell-dashboard.svg)

**Why this alert matters**  
Hartwell reported PHP session warnings and an unfamiliar file, `health-check.php`, in the webroot. The investigation tested whether requests to that file led to commands running under the web account.

## Investigation timeline

[View the visual attack path and technical evidence timeline](investigation-timeline.md) — all eight stages reviewed, with earlier activity kept separate from the official case window.

## Case questions

These were my starting questions for the follow-up investigation. Selected observations are documented in the timeline, with unverified leads kept separate.

<details>
<summary><strong>01 · Initial access</strong> — Did a web request lead to command execution?</summary>

I’ll compare Apache requests and PHP errors with file writes and process launches on `debian13`. A close timestamp gives me a lead. I’ll check which process launched the command and which account ran it before connecting it to the request.

</details>

<details>
<summary><strong>02 · Data access</strong> — What evidence would show that data left the server?</summary>

I’ll distinguish three events in the timeline — reading a configuration file, accessing database records and sending data in an HTTP response. Evidence of one doesn’t establish the next. A large response alone can’t tell me what it contained.

</details>

<details>
<summary><strong>03 · Scope</strong> — Did the activity extend beyond the web server?</summary>

I’ll compare authentication records with the expected administrator activity and look for evidence of successful connections. A scan alone doesn’t establish access to another machine. With only one host in scope, I’ll document where I’d need logs from a second system.

</details>

## Log guide

![Case roadmap for seven tables. The final report explains which outcomes the evidence supports.](assets/table-map.webp)

The diagram shows the lab scenario. The [final report](hunt-report.md) distinguishes attempted actions from verified outcomes.

<details>
<summary><strong>Explore all seven Microsoft Sentinel tables</strong></summary>

| Source | What I’ll check |
| --- | --- |
| `HartwellApache_CL` | Request source, path, method and response status |
| `HartwellApacheError_CL` | PHP warnings near the request |
| `HartwellHTTPEnriched_CL` | HTTP request headers and decoded commands |
| `HartwellSysmon_CL` | Parent process, command line and user |
| `HartwellAudit_CL` | System calls and file activity |
| `HartwellSyslog_CL` | Service and scheduled activity |
| `HartwellAuth_CL` | Authentication attempts and outcomes |

**Time filter** · I’ll use `OriginalTime` for the 12-hour investigation window. In this lab, `TimeGenerated` reflects ingestion time.

</details>

## Extended investigation — outside official scope

**Practice review: December 24, 2026** · Section 2, Q3 (The Payload)

While reviewing requests to `health-check.php` from `192.168.1.100`, I noticed a first-seen date earlier than the official October 23 investigation window. With AI-assisted query refinement, I expanded the time scope and identified 26 additional requests across five earlier dates. This is a separate lead, not a revision of the original lab's confirmed incident timeline.

### HTTP request timeline

| Date (2026, as displayed in the logs) | HTTP 200 | HTTP 404 | HTTP 500 | Total | Observed request activity |
| --- | ---: | ---: | ---: | ---: | --- |
| Oct 13 | 5 | 0 | 0 | 5 | Identity check; attempted download and execution |
| Oct 16 | 5 | 0 | 0 | 5 | Account, software, network, process and database discovery requests |
| Oct 18 | 6 | 0 | 0 | 6 | OS and process discovery; database queries |
| Oct 20 | 7 | 0 | 0 | 7 | Potential timestamp manipulation, file relocation and monitoring disruption |
| Oct 22 | 3 | 0 | 0 | 3 | Additional POST requests |
| **Earlier activity subtotal** | **26** | **0** | **0** | **26** | **Outside the official window** |
| Oct 23 — official window | 115 | 1 | 8 | 124 | Webshell-related HTTP requests |
| **Total** | **141** | **1** | **8** | **150** | |

> HTTP 200 means a successful HTTP response, not proof that an embedded command executed successfully. The earlier records could represent the same incident or separate lab activity. The underlying command outcomes and relationship to the official incident remain unverified. Sysmon file creation was not independently verified; the query returned no matches.

### October 20 — attempted monitoring disruption (before official incident window)

Source: `HartwellApache_CL`, requests to `health-check.php` from `192.168.1.100`.

| Timestamp (as displayed) | Requested command | Intended action | HTTP status |
| --- | --- | --- | ---: |
| Oct 20, 2026, 10:10:20 PM | `auditctl -D` | Remove audit rules | 200 |
| Oct 20, 2026, 10:13:20 PM | `systemctl stop sysmon` | Stop Sysmon monitoring | 200 |

**Why the execution account matters — Section 3, Q1:** In a subsequent Sysmon query, I observed 62 `/usr/bin/dash` process creations under `www-data`, with Apache as the parent. As a normally unprivileged web service account, `www-data` illustrates least privilege: it should not have the administrative permissions required to remove audit rules or stop system services. These earlier HTTP requests may therefore represent attempted defense evasion, not successful changes. The later process findings do not independently establish the execution identity or outcome of either October 20 request; those require timestamp-correlated endpoint and system evidence.

### MITRE ATT&CK — preliminary mapping of observed requests

| Observed behavior | Technique |
| --- | --- |
| Requests to suspected PHP webshell | [T1505.003 — Web Shell](https://attack.mitre.org/techniques/T1505/003/) |
| Identity checks | [T1033 — System Owner/User Discovery](https://attack.mitre.org/techniques/T1033/) |
| Installed software enumeration | [T1518 — Software Discovery](https://attack.mitre.org/techniques/T1518/) |
| Running process enumeration | [T1057 — Process Discovery](https://attack.mitre.org/techniques/T1057/) |
| Attempted file timestamp manipulation | [T1070.006 — Timestomp](https://attack.mitre.org/techniques/T1070/006/) |
| Attempts to disable monitoring | [T1562.001 — Impair Defenses](https://attack.mitre.org/techniques/T1562/001/) |

**Learning takeaway:** I questioned an unexpected timestamp instead of treating the supplied investigation window as an absolute boundary. Comparing scoped and unscoped query results helped uncover additional leads while preserving the distinction between observed requests and verified execution.

## Section 4 — Network mapping

**Practice review: December 24, 2026** · Evidence ID: S4F1 · MITRE ATT&CK: T1016 (System Network Configuration Discovery)

I looked at Sysmon to see which network discovery commands ran under `www-data`. I found five process creation records for `/usr/bin/dash`.

| October 23, 2026 (time as displayed) | Command | What it checks |
| --- | --- | --- |
| 8:22:10 AM | `ss -tlnp` | Listening TCP services |
| 8:24:42 AM | `ip neigh` | Neighboring devices; the same command also requested DNS configuration |
| 10:02:28 AM | `ss -tlnp` | Listening TCP services again |
| 10:12:49 AM | `ip addr show` | Network interfaces and IP addresses |
| 10:12:57 AM | `ip neigh` | Neighboring devices again |

<details>
<summary><strong>KQL and evidence</strong> — five reported process creation events</summary>

```kql
HartwellSysmon_CL
| where RuleName == "ProcessCreate"
| where User == "www-data"
| where CommandLine has_any ("ip addr", "ip neigh", "ss -", "ip a")
| project OriginalTime, Image, CommandLine, User
| order by OriginalTime asc
```

All five returned events show the user as `www-data` and the image as `/usr/bin/dash`. The supplied results establish that these commands were launched. They do not show the command output or prove what other hosts or services were discovered. Timestamp display timezone was not independently verified.

</details>

**What I learned:** A service listening only on localhost is not normally reachable directly from another machine. If someone gains command execution on that server, they may be able to reach local services that are not exposed to the network. Database authentication and permissions still matter. The case brief describes MySQL on localhost; the Sysmon results above do not independently verify that it was listening or accessed.

## Review method

I completed the original hunt on time. On the second pass, I practiced how to write KQL and explain my reasoning before asking AI for feedback.

1. Write down the question and what evidence would change my mind.
2. Draft a KQL query, then check the time range and the fields that connect the events.
3. Record the relevant timestamps in UTC and explain what the logs establish. Keep alternative explanations alongside the finding.
4. Compare my first attempt with any feedback and document what I changed and why.

*AI helped organize this overview and design the dashboard. The final report also draws on exported results and practice notes.*
