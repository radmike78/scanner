# Review campaign history and deadlines

1. As an analyst or approver, open **Remediation** and choose **Refresh tasks**. For a history that includes closures, change **Show** from **All open tasks** to **All tasks**. Search for a specific owner, application, advisory, action or component if needed.
2. Expand **Campaign report**. It starts with **all matching tasks across pages**. Choose a **Report focus** such as overdue tasks or expiring grants. To compare capture periods, select an **Assessment month**. The report and all three exports respect both filters. The assignment list below stays unchanged.
3. Expand **Owners** to see who has overdue work, **History by assessment month** to compare groups, or **Source tasks** to open the exact finding. When the server reports a recurrence, **Earlier closure** links to its prior decision. Changing the outer search, status or sort resets the report.

## Interpret the counts

The authenticated campaign snapshot supplies the reference time. Dates include the entire UTC day. A Friday deadline first becomes overdue on Saturday. The server decides whether a task is overdue, whether a grant is active and whether a later observation merits another review. Refresh tasks to see a new snapshot.

| Measure | Interpretation |
|---|---|
| Deadline status | Overdue, due today, due one through seven days from today, later, undated, unclear or closed. The original deadline still applies during an exception. |
| Exceptions | Pending requests, active grants, expired requests or grants, and declines reflect the latest recorded state per task. Expiring grants end today or in the next seven days. An overdue task may have an expiring grant. |
| Owner workload | Active includes every state except closure by human review. Urgent, overdue, held and undated counts can overlap. Unassigned tasks stay visible. |
| Assessment history | Current workload grouped by the original capture month in UTC. Missing or invalid timestamps appear as unknown. Future captures stay separate. The report has no month-end decision snapshots or time of closure, so it cannot establish historical SLA attainment. |
| Reported after closure | The ledger links a later affected observation to an earlier closed task. Check the sources before drawing conclusions about the cause or the effectiveness of a fix. |

The same finding may appear in multiple assessments. Saved assessments and jobs without results always refer to the full authorized local history. A missing result cannot establish absence. Check individual assessments for scanner coverage. Counts alone cannot establish distinct vulnerabilities or independently verified fixes.

## Export the current report

* **Save tasks CSV** downloads one row per selected task, including job, finding index, prior references, capture month, deadline status and signed days until due. Negative days indicate time past the deadline. Formula-like text receives a protective apostrophe. Use JSON for exact strings. This option requires at least one match.
* **Save report JSON** includes the snapshot time, scope, counts, owner groups, monthly groups, deadlines, exceptions, caveat and task fields. The schema remains `krino.campaign-report/v1` with additive fields. `scope.before_focus` counts the campaign matches. `scope.matching_tasks` counts rows after applying report filters.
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
