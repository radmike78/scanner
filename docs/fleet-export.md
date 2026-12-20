# Export a campaign report

In the local evaluation console, open **Remediation** as an analyst or approver. Reload tasks for a fresh view. Choose a status or search for an owner, application, advisory, action or component. Open **Campaign report** to see the active workload by owner. The report covers **all matching tasks** including those beyond the first page.

* **Save tasks CSV** downloads one row per matching historical task. Job and finding index identify the source assessment. Formula-like values receive a protective apostrophe. Use JSON for exact values. This option requires at least one match.
* **Save report JSON** includes the snapshot time, scope, totals, owner groups, coverage caveat and task fields. The schema is `krino.campaign-report/v1`. Use this for local processing, including an empty search.
* **Print summary** opens the browser print dialog with task totals and owner groups. Select **Save as PDF** if available. Check the preview before saving. The summary excludes task-level detail.

## Interpret the counts

The server evaluates deadlines at the recorded snapshot time. Active means every state except human closure. Urgent, overdue, held and undated counts apply only to active tasks. They can overlap. Unassigned tasks remain visible. Owners with the most overdue work appear first. A repeated finding in two captures may have two tasks. Retain the assessment date and origin when comparing rows.

Saved assessment and missing-result job counts apply to the whole authorized local history, even with a filter. The report cannot establish scanner coverage, independent remediation or distinct vulnerabilities. Use **Review task** and the source assessment for original evidence and coverage. A missing result cannot establish absence.

## Data handling

The browser derives all three views from the existing authenticated campaign response. It never sends the search terms or exported files to another service. Downloaded files are unsigned and may contain sensitive asset names, findings and assignments. Apply local access, sharing and retention policies. An export does not grant approval or change any decision.

Run the offline data tests with Node.js available.

```sh
python3 -B -m unittest discover -s scripts -p 'test_fleet_export.py'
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
