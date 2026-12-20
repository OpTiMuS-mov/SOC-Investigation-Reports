# Brutus – Event timeline

All times below are UTC because the Sherlock tasks explicitly requested UTC. Entries are transcribed from the completed task results and await independent validation against the raw log files.

| # | Time (UTC) | Event | Evidence | Confidence |
|---|---|---|---|---|
| 1 | 2024-03-06 06:37:24 | First SSH session recorded for the attacker source `65.2.161.68`. | HTB task result; raw `auth.log` correlation pending. | Pending validation |
| 2 | 2024-03-06 08:32:45 | Manual interactive login to the server (session `37`). | HTB task result; raw `wtmp` correlation pending. | Pending validation |
| 3 | After access | Additional local account `cyberjunkie` created and used as a persistence mechanism. | HTB task result; exact account-creation timestamp not captured in the supplied screenshot. | Pending validation |
| 4 | After access | A `curl` command was used to retrieve `linper.sh` from a GitHub raw-content URL. | HTB task result; execution and script behaviour not established. | Command observed; execution not established |

## Important distinction

The screenshot reports the first SSH session time and the manual interactive login time as separate answers. The timeline preserves that distinction. Do not infer an exact timestamp for account creation or script download until the original log records are parsed.

## Evidence attribution

All timeline entries are attributed to the completed HTB Sherlock task results. No entry has been re-derived from the raw `auth.log` or `wtmp` records in this repository. Timestamps retain the UTC timezone specified by the source task.
