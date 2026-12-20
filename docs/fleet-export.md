# Review campaign history and deadlines

1. As an analyst or approver, open **Remediation** and choose **Refresh tasks**. For a history that includes closures, change **Show** from **All open tasks** to **All tasks**. Search for a specific owner, application, advisory, action or component if needed.
2. Expand **Campaign report**. It starts with **all matching tasks across pages**. Choose a **Report focus** such as overdue tasks or expiring grants. To compare capture periods, select an **Assessment month**. The report and all three exports respect both filters. The assignment list below stays unchanged.
3. Expand **Owners** to see who has overdue work, **History by assessment month** to compare groups, or **Source tasks** to open the exact finding. When the server reports a recurrence, **Earlier closure** links to its prior decision. Changing the outer search, status or sort resets the report.

## Interpret the counts

The authenticated campaign snapshot supplies the reference time. Dates include the entire UTC day. A Friday deadline first becomes overdue on Saturday. The server decides whether a task is overdue, whether a grant is active and whether a later observation merits another review. Refresh tasks to see a new snapshot.

| Measure | Interpretation |
|---|---|
| Deadline status | Overdue, due today, due one through seven days from today, later, undated, unclear or closed. An exception alone never moves a deadline. |
| Exceptions | Pending requests, active grants, expired requests or grants, and declines reflect the latest recorded state per task. Expiring grants end today or in the next seven days. An overdue task may have an expiring grant. |
| Owner workload | Active includes every state except closure by human review. Urgent, overdue, held and undated counts can overlap. Unassigned tasks stay visible. |
| Assessment history | Current workload grouped by the original capture month in UTC. Missing or invalid timestamps appear as unknown. Future captures stay separate. |
| Closure history | Currently closed tasks grouped by the month of their most recent review closure in UTC. Compare each closure with both its initial deadline and its deadline at closure. Unknown timing remains a separate count. |
| Reported after closure | The ledger links a later affected observation to an earlier closed task. Check the sources before drawing conclusions about the cause or the effectiveness of a fix. |

The same finding may appear in multiple assessments. Saved assessments and jobs without results always refer to the full authorized local history. A missing result cannot establish absence. Check individual assessments for scanner coverage. Counts alone cannot establish distinct vulnerabilities or independently verified fixes.

## Check whether an extension changed the outcome

Choose **All tasks**, then expand **Campaign report**. Select **Extended after due date** to find tasks that were overdue when an extension was recorded. This includes tasks that have since closed. For a comparison across the whole filtered list choose **All matches**.

1. Open **Deadline changes and closures**. The counts refer to tasks, so a task with three extensions contributes once to the extension count.
2. Open **History by closure month · UTC** to compare original and final deadlines for currently closed tasks. The **Assessment month** filter still selects by capture. An assessment from January can have a February closure.
3. In **Source tasks**, expand **Deadline history**. Follow the finding link to review its full decision record.

For example, suppose a task was due on February 13. On February 14 an analyst moved the deadline to February 29. A reviewer closed the task later that month on February 29. The report records an extension after the due date, a late closure against the original commitment, and an on-time closure against the final date. Changing only the owner leaves both commitments intact.

**Reopened after review closure** identifies a task whose own closure was reversed. It stays in the active workload until closed again. Withdrawing a request or exception does not count as reversing a closure. **Reported after closure** instead links a later assessment to a different task. Neither measure establishes an independently verified regression.

These groups describe the ledger at the report snapshot. They cannot reconstruct an entire month-end backlog or establish contractual SLA compliance. Refresh after a concurrent decision. Timing remains unknown if the latest ledger event arrived after the snapshot or the history was unavailable.

## Read the API fields

The authenticated `GET /local/campaigns` response includes an optional `deadline_history` for each assigned task. Each history uses the verified ledger of that assessment and finding. It includes counts of date changes, extensions, late extensions and reopenings. The `points` array retains the first assignment and up to seven most recent deadline changes, closures or reopenings. The `omitted` count identifies intermediate events left out of this view. Counters include them. Identifiers for participants, credentials, evidence hashes and reasons are excluded from these points.

Each point contains the UTC event time, change type and due date. A late extension carries `late_extension: true`. A closure includes `original_outcome` and `outcome` against the initial and then-current dates. Values are `on_time` or `late`. No closure timestamp is inferred from a capture, an approval or an application test.

## Export the current report

* **Save tasks CSV** downloads one row per selected task, including original and latest deadlines, closure outcomes and timestamps. The `deadline_events` cell contains a JSON array when available. Negative days until due indicate time past the deadline. Formula-like text receives a protective apostrophe. Use JSON for exact strings. This option requires at least one match.
* **Save report JSON** includes the snapshot time, scope, counts, owner groups, monthly groups, deadlines, exceptions, caveat and task fields. The schema remains `krino.campaign-report/v1` with additive `deadlines` and `closure_months` fields. `scope.before_focus` counts the campaign matches. `scope.matching_tasks` counts rows after applying report filters.
* **Print summary** opens the browser print dialog. Choose **Save as PDF** where available. Check the preview. The summary includes all selected owner and monthly groups and omits task-level detail.

The browser creates each view from the authenticated response to `GET /local/campaigns`. No search terms, credentials or files go to external services. Exports omit assignment handles and can still contain sensitive names and findings. Protect downloaded reports according to local retention and access policies. These unsigned exports confer no authority.

Run the data tests with Node.js. Add the optional browser exercise on a host with Python Playwright and Chromium. It uses local fixtures and tests keyboard access, mobile layout, filtering, downloads and the PDF renderer.

```sh
python3 -B -m unittest discover -s scripts -p 'test_fleet_export.py'
KRINO_TEST_FLEET_BROWSER=1 python3 -B -m unittest discover -s scripts -p 'test_fleet_export.py'
```

## Set deadlines

In **Remediation**, filter by owner, application or component and choose a sort
order. As the analyst, expand **Set deadlines**. Select up to 20 visible tasks,
enter a UTC deadline and a short non-sensitive note. Confirm the count before
assigning the tasks to the local analyst. Changing the list clears selections.
Use **Review task** to inspect individual decisions. The reviewer cannot assign
or schedule from this view.

Each eligible row from `GET /local/campaigns` includes an assignment reference
with the snapshot digest, subject hash and observed ledger revision. The client
posts one `assign` decision per task to `/local/report/{job}/decision`, advancing
that job's expected revision only after a matching acknowledgement. The server
rechecks session, workflow and revision. A stale or unconfirmed result stops
the batch. Earlier writes persist. Check history before a retry. This records
deadlines only and grants no build, exception or release authorization.
