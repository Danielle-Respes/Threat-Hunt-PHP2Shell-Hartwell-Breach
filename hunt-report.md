# PHP2Shell — Final threat hunt report

[Hunt overview](README.md) · [Detailed investigation notes](investigation-timeline.md) · [KQL checks](#kql-checks)

**Danielle Respes · Cyber range simulation**  
Original hunt completed November 13, 2026 · Coached review December 24, 2026

## What happened

A visitor used a WordPress webshell to run Linux commands as the web service account, `www-data`. The commands targeted site secrets and user records. The investigation established execution on **one server**. The exported evidence leaves two questions open. What data reached the requester? Did anyone gain access to a second host?

**Scope.** Microsoft Sentinel, `LAW-HuntPractice`, October 23, 2026, 04:00–16:00 UTC. I used `OriginalTime` to scope the hunt on `debian13` (192.168.1.120). The case identifies 192.168.1.100 as the external client. The exports lack response bodies, complete authentication and flow records, and destination-host logs.

## Reading the evidence

### 1. Which source was scanning?

The server itself accounted for 1,428 requests, nine more than the external client. The client stood out because of what it requested and how it identified itself. Apache denied access to `/server-status` and `/.htaccess` at 08:17:30 and 08:17:33 UTC. Of the client's 1,419 requests, 93 carried the Nmap Scripting Engine label. That supports scanning with high confidence. A User-Agent alone cannot identify the operator. **A1–A2**

![Top ten User-Agents from the external client, including 93 Nmap-labelled requests out of 1,419](assets/user-agents.webp)

<details>
<summary>View the original Apache traffic chart</summary>

![Apache request activity for 192.168.1.100 across the investigation window](assets/apache-traffic.webp)

The query filters in UTC. The chart uses the portal display clock. Use the UTC evidence below for event times.
</details>

### 2. How did the visitor run commands?

The range attributes entry to the PHP session upload-progress handler. The Apache export contains 75 session warnings. An error at 08:22:04 UTC names evaluated code in `/var/www/html/health-check.php`. This places the file on the server by that time. The file-creation search returned no match, so the exact write and vulnerability remain case-supplied details. **A2–A3**

The second pass identified 62 Apache-child `dash` process starts as `www-data`. All 45 exported `X-HMG-Debug` values matched the decoded field after Base64 decoding and ROT13. Matching commands in HTTP and Sysmon support webshell execution with high confidence. One request can produce several processes. **A3–A5**

### 3. What was at risk?

| Evidence | Interpretation |
| --- | --- |
| Seven configuration process records and seven database records. The commands targeted `wp-config.php`, email addresses and password hashes. | Treat credentials as exposed. The records do not reveal how many rows were returned. |
| Header rows 32–33 and matching process records target Base64 encoding of the configuration and `wp_users`. | Strong evidence of attempted extraction. The scenario reports exfiltration. The response contents and transfer size remain unverified. |
| Header rows 34–36 request a hidden copy of the sleep utility, a five-minute cron entry and a listing. | Persistence was attempted. The command alone cannot confirm a recurring job or a working implant. |

**Evidence** · A4–A5. The process exports include password arguments, so raw records and reversible headers are omitted.

### 4. What limited the attacker?

The website account attempted to stop monitoring services and remove audit rules. Later Sysmon records show log inspection. Restricted privileges likely helped preserve visibility, although the exports lack individual service return codes. **A5**

At **12:24:38.026 UTC**, the SSH-related result showed a search for key files under `/home`. The command inspected local files. It never opened a remote session. The 45 decoded requests contained zero whole-word matches for SSH, SCP, rsync, nc or ncat. Other ways to move between hosts remain possible. **A4–A6**

## What changed on the second pass

I questioned an unexpected timestamp and expanded the search. I found **26 earlier requests on five dates** and kept them separate from the 124 in-window requests. I also learned to check the full command behind a keyword hit before calling it lateral movement.

The report review matched all 75 warning timestamps in the UTC export to Apache raw times at millisecond precision. Some other exports omit the zone. The first and last webshell parse errors were 1 h 57 min 22 s apart at whole-second precision. Total dwell time remains unknown.

## Recommended response

1. **High priority.** Isolate the server and preserve volatile evidence, logs and cron state. Rotate exposed secrets and invalidate sessions to reduce reuse risk.
2. **High priority.** Verify PHP patch and configuration status, restrict webroot writes and rebuild from trusted media. Check application behavior before restoring service.
3. **Detection test.** Correlate a populated control header with an Apache child shell on the same host within 60 seconds. Review legitimate diagnostic scripts. Check cron activity involving memory-backed paths against approved jobs. These proposals have not been deployed or tested.

## KQL checks

These reconstructed queries follow the supplied schema. They were not rerun in the workspace for this report. A6 is a proposed follow-up. Keep query output private.

<details>
<summary>A1   Source comparison and request status</summary>

```kql
HartwellApache_CL
| where OriginalTime between (datetime(2026-10-23T04:00:00Z) ..
    datetime(2026-10-23T16:00:00Z))
| summarize Requests=count(), Agents=count_distinct(UserAgent),
    NSE=countif(UserAgent contains "Nmap Scripting Engine"),
    PathHits=countif(URI contains "health-check.php"),
    Errors=countif(URI contains "health-check.php" and StatusCode == "500")
    by SourceIP
| order by Requests desc
```
</details>

<details>
<summary>A2   Error chronology and UTC calibration</summary>

```kql
HartwellApacheError_CL
| where OriginalTime between (datetime(2026-10-23T04:00:00Z) ..
    datetime(2026-10-23T16:00:00Z))
| where ClientIP == "192.168.1.100"
| order by OriginalTime asc
| project UTC=strcat(format_datetime(OriginalTime,"yyyy-MM-dd HH:mm:ss.fff"),
    "Z"), Message, RawLine
```
</details>

<details>
<summary>A3   Apache shell lineage and file leads</summary>

```kql
HartwellSysmon_CL
| where OriginalTime between (datetime(2026-10-23T04:00:00Z) ..
    datetime(2026-10-23T16:00:00Z))
| where (RuleName == "ProcessCreate" and User == "www-data"
    and ParentImage endswith "/apache2" and Image == "/usr/bin/dash")
    or (RuleName == "FileCreate" and
    (CommandLine contains "health-check.php" or
     CurrentDirectory contains "/var/www/html"))
| summarize Rows=count() by RuleName, ParentImage, Image, User
```
</details>

<details>
<summary>A4   Command-bearing requests and remote terms</summary>

```kql
HartwellHTTPEnriched_CL
| where OriginalTime between (datetime(2026-10-23T04:00:00Z) ..
    datetime(2026-10-23T16:00:00Z))
| where uri == "/health-check.php" and isnotempty(x_hmg_debug_raw)
| extend RemoteTerm=x_hmg_debug_decoded has_any
    ("ssh", "scp", "rsync", "nc", "ncat")
| order by OriginalTime asc
| project UTC=strcat(format_datetime(OriginalTime,"yyyy-MM-dd HH:mm:ss.fff"),
    "Z"), id_orig_h, id_resp_h, method, uri, RemoteTerm, x_hmg_debug_decoded
```
</details>

<details>
<summary>A5   Compare process activity with the requests</summary>

```kql
HartwellSysmon_CL
| where OriginalTime between (datetime(2026-10-23T04:00:00Z) ..
    datetime(2026-10-23T16:00:00Z))
| where RuleName == "ProcessCreate" and User == "www-data"
| where CommandLine contains "wp-config.php"
    or CommandLine contains "wp_users" or CommandLine contains "/dev/shm"
    or CommandLine has_any ("systemctl","auditctl","sysmon","crontab",
        "ssh","scp","rsync","nc","ncat","authorized_keys","id_rsa","id_ed25519")
| order by OriginalTime asc
| project UTC=strcat(format_datetime(OriginalTime,"yyyy-MM-dd HH:mm:ss.fff"),
    "Z"), Image, ParentImage, User, CommandLine
```
</details>

<details>
<summary>A6   Follow-up check for access evidence</summary>

```kql
HartwellAuth_CL
| where OriginalTime between (datetime(2026-10-23T04:00:00Z) ..
    datetime(2026-10-23T16:00:00Z))
| where Process contains "sshd" or Message contains "session opened"
| project OriginalTime, Hostname, Process, Message
| order by OriginalTime asc
```
</details>

**Sources and assistance.** The Hartwell brief and data dictionary, Apache errors and UTC warning export, enriched HTTP export, Sysmon process extracts and second-pass query notes. ChatGPT helped with KQL, interpreting Linux concepts, checking the exports and drafting this report. Some findings rely on practice notes or the case brief. I have not independently verified every claim against live logs.
