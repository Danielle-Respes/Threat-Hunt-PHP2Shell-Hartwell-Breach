# PHP2Shell — The Hartwell Breach

**Cyber range threat hunt · Completed on time · Follow-up review in progress**

I finished the original hunt on time. Now I’m going back through it to see which findings I can reproduce on my own. My goal is to explain why I chose a query and what the results support before I ask AI for feedback.

## How I’ll review each finding

1. Write down the question and what evidence would change my mind.
2. Draft a KQL query, then check the time range and the fields that connect the events.
3. Record the relevant timestamps in UTC and explain what the logs establish. Keep alternative explanations alongside the finding.
4. Compare my first attempt with any feedback and document what I changed and why.

## What I’m practicing

One question I want to test is whether a web request led to command execution. I’ll look for a matching process event on the same host and check which process launched it. If all I can match is the timing, I’ll leave the connection unconfirmed.

AI helped draft this overview. The review is still underway, and I haven’t published case findings here yet.
