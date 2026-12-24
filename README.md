# PHP2Shell — The Hartwell Breach

![Seven Microsoft Sentinel tables covering web requests, endpoint activity, system events and authentication on one Debian server over 12 hours](assets/hartwell-sentinel.webp)

**Cyber range hunt completed on time** · Independent review in progress

[Case questions](#case-questions) · [Log guide](#log-guide) · [Review method](#review-method)

![High severity lab alert on debian13. Seven Microsoft Sentinel tables cover 23 October 2026 from 04:00 to 16:00 UTC.](assets/hartwell-dashboard.svg)

**Why this alert matters**  
The lab brief reports that `www-data`, the account Apache uses to serve the site, wrote files to the WordPress webroot. Hartwell expects that account to write only to the uploads directory. The first question is where those files landed.

## Case questions

Expand a question to see how I’ll test it. These checks are part of my follow-up review. I haven’t published verified findings yet.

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

<details>
<summary><strong>Explore all seven Microsoft Sentinel tables</strong></summary>

| Source | What I’ll check |
| --- | --- |
| `HartwellApache_CL` | Request source, path, method and response status |
| `HartwellApacheError_CL` | PHP warnings near the request |
| `HartwellHTTPEnriched_CL` | HTTP request and response details |
| `HartwellSysmon_CL` | Parent process, command line and user |
| `HartwellAudit_CL` | System calls and file activity |
| `HartwellSyslog_CL` | Service and scheduled activity |
| `HartwellAuth_CL` | Authentication attempts and outcomes |

**Time filter** · I’ll use `OriginalTime` for the 12-hour investigation window. In this lab, `TimeGenerated` reflects ingestion time.

</details>

## Review method

I completed the original hunt on time. On this second pass, I’m practicing how to write KQL and explain my reasoning before asking AI for feedback.

1. Write down the question and what evidence would change my mind.
2. Draft a KQL query, then check the time range and the fields that connect the events.
3. Record the relevant timestamps in UTC and explain what the logs establish. Keep alternative explanations alongside the finding.
4. Compare my first attempt with any feedback and document what I changed and why.

*AI helped organize this overview and design the dashboard. The case details come from the cyber range brief.*
