# PHP2Shell — Investigation timeline

[Back to the hunt overview](README.md)

**Original hunt completed on time · Practice review completed December 24, 2026 · 18/18 flags reviewed · 1,750/1,750 original points**

I completed this hunt on time and am going back through the evidence to improve my KQL and investigative skills. This timeline is intended to be easy to read without losing the technical details. AI helped organize the evidence and refine queries; the findings come from the lab records and case materials.

## The story so far

[![Eight illustrated stages of the Hartwell investigation, from the first web probes to the limits of the evidence.](assets/hartwell-story.svg)](assets/hartwell-story.svg)

<details>
<summary>Read the eight stages as text</summary>

1. **Reconnaissance.** One client sent 1,419 requests. Of those, 93 identified themselves as Nmap.
2. **Initial access.** Unusual multipart POST requests and PHP session warnings pointed to a possible entry route.
3. **Remote control.** A webshell received commands. Apache launched shells under the website account, `www-data`.
4. **Discovery.** Commands checked network settings, listening ports and monitoring tools.
5. **Credential access.** Commands targeted WordPress configuration settings and user password hashes.
6. **Defense evasion.** The attacker tried to stop monitoring services. Sysmon continued recording activity.
7. **Persistence.** Requests called for a hidden file and a cron job scheduled to run every five minutes. Recurring execution remains unverified.
8. **Damage assessment.** HTTP requests targeted site data. The reviewed logs could not confirm successful transfer or access to a second host.

</details>

The diagram follows the investigation sections, not a strict event-by-event chronological sequence. The lab's official window is October 23, 2026, 04:00–16:00 UTC. Earlier activity is documented separately; whether it relates to the same incident remains unverified.

## Extended activity — before October 23

| Date (as displayed) | HTTP 200 responses | Observed activity |
| --- | ---: | --- |
| Oct 13 | 5 | Webshell requests; identity check and file download/execution attempts |
| Oct 16 | 5 | System discovery and database queries |
| Oct 18 | 6 | Further discovery and database queries |
| Oct 20 | 7 | File relocation and monitoring disruption requests |
| Oct 22 | 3 | Additional POST requests |
| **Total** | **26** | **Earlier requests to investigate separately** |

On October 20, requests to remove audit rules (10:10:20 PM) and stop Sysmon (10:13:20 PM) returned HTTP 200. A request targeting the later persistence path, `/dev/shm/.cache-helper`, also appeared at 9:58:00 PM. HTTP 200 does not establish command success.

## October 23 — evidence timeline

Times in this table are as displayed in the supplied exports or query results. Timezone normalization and the relationship between the different views need verification before use as an authoritative UTC timeline.

| Time | Evidence | Source |
| --- | --- | --- |
| 8:22:10 AM | Listening TCP services queried | S4F1 · Sysmon |
| 8:24:23 AM | WordPress database settings targeted | S5F1 · Sysmon |
| 8:24:28–8:24:33 AM | User records and password hashes targeted | S5F2 · Sysmon |
| 8:24:38 AM (12:24:38 UTC) | Local SSH key-file discovery attempt; no remote connection in this event | S8F2 · Sysmon |
| 8:24:42–8:25:10 AM | Neighbor/DNS discovery and monitoring checks | S4F1/S4F2 · Sysmon |
| 8:25:38 AM | Cron scheduling attempt, every five minutes | S7F1 · Sysmon |
| 8:26:02–8:26:06 AM | Attempts to stop Sysmon, auditd and SplunkForwarder | S4F2/S6F1 · Sysmon |
| 10:01:23–10:19:26 AM | 45 requests with encoded command-bearing headers | S3F2/S3F3 · Enriched HTTP |
| 10:02:28 AM | Listening services queried again | S4F1 · Sysmon |
| 10:03:31–10:03:42 AM | User records and password hashes targeted again | S5F2 · Sysmon |
| 10:04:08 AM | Configuration file metadata and contents targeted | S5F1 · Sysmon |
| 10:08:11–10:09:16 AM | Configuration settings and database records targeted | S5F1/S5F2 · Sysmon |
| 10:12:49–10:12:57 AM | Interfaces and neighbors queried | S4F1 · Sysmon |
| 10:13:14–10:13:21 AM | Crontab and running services inspected | S7F1/S4F2 · Sysmon |
| 10:13:55–10:14:07 AM | Audit rules and monitoring services targeted | S6F1 · Sysmon |
| 10:14:14 AM | Monitoring service status check | S4F2 · Sysmon |
| 10:14:39 AM | Configuration file targeted for Base64 encoding | S5F1 · Sysmon |
| 10:15:15 AM | Entire WordPress user table targeted for Base64 encoding | S5F2 · Sysmon |
| 10:15:49 AM | Request to copy the legitimate sleep utility to a hidden memory-backed path | S7F2 · Enriched HTTP |
| 10:16:00 AM | Cron installation command appears in HTTP and Sysmon records | S7F1/S7F2 · Both |
| 10:16:12 AM | Crontab inspected again | S7F1 · Sysmon |
| 10:18:55–10:19:10 AM | Monitoring logs inspected; Sysmon still recording processes | S4F2/S6F2 · Sysmon |

Separately, the S2F1 CSV records 75 PHP session warnings between 08:18 and 09:57 UTC. The warning messages do not literally identify the vulnerable upload-progress feature; that identification is supported by the case documentation.

## Technical evidence guide

| Stage | Source table(s) | Evidence / scope limitation | ATT&CK mapping |
| --- | --- | --- | --- |
| Reconnaissance | HartwellApache_CL | Suspicious source and Nmap indicators identified during practice | T1595 |
| Initial access | HartwellApacheError_CL; HartwellHTTPEnriched_CL; HartwellApache_CL | 75 warnings, eight multipart POSTs, 124 official-window webshell-path requests; file creation not independently verified | T1190; T1505.003 |
| Execution | HartwellSysmon_CL; HartwellHTTPEnriched_CL | 62 Apache-spawned dash executions under www-data; 45 command-bearing header requests; ROT13/Base64 | T1059.004; T1027 |
| Discovery | HartwellSysmon_CL | Five network discovery events; 18 monitoring-related process events | T1016; T1518.001 |
| Credential access | HartwellSysmon_CL | Seven config-related and seven database-related process records; actual returned contents not visible | T1552.001; T1555 (lab mapping) |
| Defense evasion | HartwellSysmon_CL; HartwellSyslog_CL | Service-stop and audit-rule removal attempts under www-data; subsequent Sysmon records preserved. Direct failure messages not independently found | T1562.001 |
| Persistence | HartwellSysmon_CL; HartwellHTTPEnriched_CL | Cron scheduling and memory-backed file staging commands; no proof of functional C2 behavior from the copied sleep utility | T1053.003; T1036.005 |
| Damage assessment | HartwellHTTPEnriched_CL; HartwellSysmon_CL | Two encoding requests correlated with process events; response bodies not available. No remote-access keyword matches in 45 decoded requests; the supplied endpoint match was a local SSH-key search | T1041 (lab-documented transfer method); T1552.004 (key search); T1021 investigated, not observed in reviewed records |

### Evidence exports retained for final report

- S2F1: `query_data.csv` — PHP session warnings.
- S3F2/S3F3: `New query (5).csv` — raw and decoded header values.
- S4F2/S6F1: `New query (6)(1).csv` — monitoring-related process events.
- S5F1: `New query (7).csv` — configuration-file activity.
- S5F2: `New query (8).csv` — database-related process events. The database password argument will be redacted in any published excerpt.
- S4F1, S7F1, S7F2: supplied query results captured in practice session.

## What limited the attacker — damage assessment

One of the most useful parts of this hunt was seeing what the attacker could do as `www-data`, and what they could not do. Getting into an application did not automatically give them control of the entire server or network.

| Control or limitation | What I found | Why it matters |
| --- | --- | --- |
| Least privilege | Apache spawned 62 shell processes under the web service account. The case documents failed monitoring service-stop and audit-rule removal attempts. | A restricted service account limits administrative changes but can still perform harmful actions within its permissions. |
| Restricted system files | The lab documents an unsuccessful attempt to read `/etc/shadow`. | System password hashes were not obtained through that documented attempt. |
| Database access is not network-wide access | Commands targeted the WordPress database. The retrieved request and process records do not establish use of those credentials on another host. | Database credentials are not necessarily OS or remote-service credentials. Credential reuse would need to be separately investigated. |
| Defense in depth | Sysmon continued recording activity after the attempted service stops. | Monitoring helped maintain visibility; this is a detection benefit, not proof that it prevented every action. |
| No observed remote-access commands in the header sample | Review of all 45 decoded HTTP command records found zero matches for SSH, SCP, rsync, nc or ncat. | No evidence of remote-access commands in this export. Absence of these keywords alone cannot rule out all lateral movement. |

**Scope and remaining risk:** The lab documents no lateral movement beyond the web server. My follow-up review found no matching remote-access keywords in the decoded header export. The endpoint query produced a local SSH-key search matching the directory name `.ssh`, not an SSH connection. I classified the result as credential discovery rather than lateral movement. Even without root privileges, the webshell, scheduled execution attempts and targeted database data still warrant containment. The available single-host telemetry does not prove that other systems were unaffected.

## Section 8 — final evidence check

| Evidence | Finding |
| --- | --- |
| S8F1 · Enriched HTTP / Sysmon | GET requests to `/health-check.php` at 10:14:39 AM and 10:15:15 AM targeted Base64 encoding of the configuration file and the WordPress user table respectively. Matching endpoint commands were previously recorded. The lab documents exfiltration through the existing HTTP responses (T1041); response contents and volume were not independently available. |
| S8F2 · Enriched HTTP | All 45 decoded commands were checked for remote-access keywords; zero matches for SSH, SCP, rsync, nc or ncat. |
| S8F2 · Sysmon | October 23 at 12:24:38.026 UTC (8:24:38 AM as displayed): a local search for SSH key files and inspection of a local `.ssh` directory under `www-data`. It did not initiate a remote connection. No key discovery or use established. |
| S8F2 · Scope | No evidence of lateral movement in reviewed results. The lab documents no outbound movement; independent verification of full network flow and authentication evidence remains limited. |

**What I learned:** A keyword hit isn't necessarily evidence of the behavior I am looking for. The final SSH result was a local key search, not lateral movement. I also learned to distinguish the data an attacker attempted to access from the contents I can actually prove were returned.

## Lessons for incident response

- Least privilege limits administrative actions but doesn't eliminate the risks of an existing application compromise.
- Successful HTTP responses alone do not prove command execution, successful credential access, or data transfer.
- Correlating web and endpoint telemetry helps distinguish requests from observed process activity.
- Volatile evidence should be preserved when safe and appropriate before rebooting; memory-backed files can disappear.
- This was a learning exercise, with AI-assisted query refinement and independent interpretation of results. The eight-section practice review is complete; evidence gaps and scope qualifications remain.

