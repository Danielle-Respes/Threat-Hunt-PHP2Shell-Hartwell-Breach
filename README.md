# PHP2Shell — The Hartwell Breach

**Original completion: November 13, 2026 (on time)** · **Second pass: December 24, 2026**  
**18/18 flags · 1,750/1,750 original points · 8/8 sections**

[**Read the final hunt report and KQL checks**](hunt-report.md) · [Visual investigation timeline](investigation-timeline.md)

![Seven Microsoft Sentinel tables covering web requests, endpoint activity, system events and authentication on one Debian server over 12 hours](assets/hartwell-sentinel.webp)

## What I investigated

Hartwell reported PHP warnings and an unfamiliar file on its WordPress server. **Was `health-check.php` checking the site or letting someone run commands?** In this cyber range simulation, I compared Apache requests with Linux process records to see what happened after the server responded.

**Tools and evidence** · Microsoft Defender XDR · Microsoft Sentinel · Azure Log Analytics · KQL · Apache · Sysmon for Linux · WordPress

[What I did well](#what-i-did-well) · [What I learned](#what-i-learned-along-the-way) · [Case questions](#case-questions) · [Log guide](#log-guide) · [Earlier requests](#extended-investigation--outside-official-scope) · [Network mapping](#section-4--network-mapping)

## Why I went back after earning all 18 flags

I finished the original hunt on time. On December 24, I went back to see how much I could explain from the logs. I practiced writing KQL, then used AI coaching to refine my queries and work through unfamiliar Linux and web concepts. One question kept coming up. **How far did the attacker actually get?**

### What I did well

![Apache showed 1,428 requests from the server and 1,419 from the client. I separated 26 earlier requests from 124 in the hunt window and checked an SSH hit that turned out to be a local key search.](assets/hartwell-second-pass.svg)

### What I learned along the way

<details>
<summary><strong>Microsoft Defender &amp; KQL</strong> — Why didn’t the busiest IP turn out to be the scanner?</summary>

I started by trying to count requests with `where`. With coaching, I learned that `where` filters rows. To compare sources, I needed `summarize count() by SourceIP`.

| Source | Requests | What made me look closer |
| --- | ---: | --- |
| `192.168.1.120` | 1,428 | This was Hartwell’s own web server. |
| `192.168.1.100` | 1,419 | 93 requests identified themselves as Nmap. The client also tried to reach restricted paths. |

I wondered if the mix of browser names was an attempt to blend in. A client can change that label, so I also checked which pages it requested and how Apache responded.

[Compare the User-Agent counts](assets/user-agents.webp)

</details>

<details>
<summary><strong>Apache &amp; PHP</strong> — What could a web request tell me about an upload?</summary>

I initially thought of `GET` as a Linux command. Here it was an HTTP method that told me what the client asked the website to do. I also had to ask what PHP did and how a form upload could reach code running on the server.

| What I saw | What I could say |
| --- | --- |
| Eight multipart POST requests | This format can carry uploaded files. It doesn’t show which request created a file. |
| 75 PHP session warnings | I couldn’t find the literal term `session.upload_progress` in the warnings. The case description supplied that connection. |
| An Apache error naming `health-check.php` | The file was present by 08:22:04 UTC on October 23. My file-creation search returned no match. |

The name sounded like a routine website check. To see what it actually did, I needed the process records.

</details>

<details>
<summary><strong>Sentinel &amp; timestamps</strong> — Why was a request dated October 13?</summary>

The official window covered 04:00–16:00 UTC on October 23. When I saw an earlier date for `health-check.php`, I questioned the timestamp. With AI help, I widened the search and compared the results.

I found **26 requests across five earlier dates**. All 26 received HTTP 200 responses. That told me the website answered. It didn’t prove that every command worked or that the same incident started ten days earlier.

[See the daily counts and earlier activity](#extended-investigation--outside-official-scope)

</details>

<details>
<summary><strong>Linux &amp; Sysmon</strong> — What could the website account actually do?</summary>

I wanted to know who was running the commands. Sysmon showed Apache starting 62 `dash` shells under `www-data`, the account the website used. That made **least privilege** from Security+ much more concrete for me.

The activity included attempts to stop monitoring and remove audit rules. Sysmon continued recording events afterward. That gave me evidence that some monitoring remained in place, even though I didn’t have a return code for every command.

I also learned why a database listening only on the server itself could still be at risk. A command running on that same server could reach a local service. Database permissions would still matter.

[Review the network discovery commands and KQL](#section-4--network-mapping)

</details>

<details>
<summary><strong>Base64, ROT13 &amp; WordPress</strong> — Did the attacker get the user records?</summary>

I learned to follow a request across three places. The HTTP header showed what someone asked for. Sysmon showed which commands started. The missing piece was the response sent back to the requester.

| Evidence | What it showed |
| --- | --- |
| 45 decoded `X-HMG-Debug` headers | The review used Base64 decoding followed by ROT13 to read the commands. |
| Requests 32 and 33, compared with Sysmon | Commands targeted the WordPress configuration and the `wp_users` table for encoding. |
| HTTP response contents | Unavailable. I couldn’t verify which email addresses or password hashes, if any, reached the requester. |

[Read the evidence behind the data exposure assessment](hunt-report.md)

</details>

<details>
<summary><strong>Linux cron</strong> — Did the hidden file run every five minutes?</summary>

I initially described the five-minute schedule as if I knew it ran. When I went back through the evidence, I could see requests to copy a program under the name `.cache-helper`, add a scheduled task and list the entries.

I’d need records showing the task actually ran at later intervals to call it recurring execution. That’s why the report describes **attempted persistence**.

</details>

<details>
<summary><strong>SSH &amp; lateral movement</strong> — Did the attacker reach another computer?</summary>

Reading the full command changed how I interpreted the SSH result. At 12:24:38 UTC, it searched local folders for key files and listed a local `.ssh` directory. That command never connected to another machine.

With AI assistance, I also checked the 45 decoded requests for remote-access commands. None matched the terms we checked. With only one server in scope, I’d want authentication logs from a second system before drawing a broader conclusion.

[See what limited the attacker](investigation-timeline.md#what-limited-the-attacker--damage-assessment)

</details>

> **How would I explain the impact to my IT director?**  
> The attacker ran commands on Hartwell’s web server. The records show attempts to collect sensitive information. I couldn’t verify what left the server or whether the attacker gained access to another system.

---

## Case questions

![High severity lab alert on debian13. Seven Microsoft Sentinel tables cover 23 October 2026 from 04:00 to 16:00 UTC.](assets/hartwell-dashboard.svg)

### Investigation timeline

[View the attack path and evidence timeline for all eight stages](investigation-timeline.md).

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

<details>
<summary><strong>View the request timeline, monitoring attempts and MITRE ATT&CK mappings</strong></summary>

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

</details>

## Section 4 — Network mapping

<details>
<summary><strong>View five Linux network discovery events, KQL and interpretation</strong></summary>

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

</details>

*AI also helped organize this overview and design the dashboard. The final report draws on exported results and practice notes.*
