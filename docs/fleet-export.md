# Review campaign history and deadlines

1. As an analyst or approver, open **Remediation** and choose **Refresh tasks**. For a history that includes closures, change **Show** from **All open tasks** to **All tasks**. Search for a specific owner, application, advisory, action or component if needed.
2. Expand **Campaign report**. It starts with **all matching tasks across pages**. Choose a **Report focus** such as overdue tasks or expiring grants. To compare capture periods, select an **Assessment month**. The report and all three exports respect both filters. The assignment list below stays unchanged.
3. Expand **Owners** to see who has overdue work, **History by assessment month** to compare groups, or **Source tasks** to open the exact finding. When the server reports a recurrence, **Earlier closure** links to its prior decision. Changing the outer search, status or sort resets the report.

## Share a filtered count summary

In **Campaign report**, choose **Report detail → Counts only**. Review the exported counts and choose CSV, JSON or **Print counts**. These controls use the same task selection, focus and month. The export contains fixed metric names and nonnegative counts. It excludes owner names, dates, links, identifiers, free text, filter values and totals outside the selection. The printed page adds a coverage reminder. Disable browser headers and footers in the print dialog. The detailed report remains available to the authorized user. Changing the outer campaign filters resets the report, including the detail setting.

A small group can still identify someone. Follow your data-sharing rules and check the saved output before sharing. Keep the full evidence privately for traceability. The count summary cannot establish scanner coverage or vulnerability closure.

For a managed [fleet report](software-assurance.md), use a reader connection and the approved plan. This example exports aggregate JSON for overdue tasks and counts linked notices from one page.

```sh
umask 077
bin/krino-platform software-fleet-report --config "$READER" --plan "$PLAN" \
  --key "$REVIEWER_PUB" --key-sha256 "$REVIEWER_PIN" \
  --counts overdue --notice-after 0 > overdue-counts.json
```

Choose one of `all`, `active`, `overdue`, `urgent`, `held` or `historical`. The latter includes tasks missing from the latest inventory or tied to an inventory without current partial results. Active counts exclude human closures. The notice metric is absent unless you supply a cursor. It counts matching notices in the selected window, including multiple changes for one task. Add `--notice-pages 4` to read up to four consecutive pages. Follow the detailed report’s `more_available` and `through` fields. Task counts describe the current inventory and should never be summed across windows. Keep the detailed report for the next private cursor. The aggregate format excludes cursors, tenant names, reviewer details, timestamps and task text. Use it separately from signed trial review and dashboard flags.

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

## Manage exceptions and renewed evidence

Exception decisions record temporary risk acceptance for one finding on one assessment. They never suppress a finding, confer a build or release permission, extend an SLA or change a source observation. A named owner must request an exception and supply a reason. A different approver can grant only the date requested or decline. Dates include the last UTC calendar day. The decision history retains requests, responses and reasons. A request or grant that has expired returns to review.

In **Remediation**, choose **Exceptions** and open **Campaign report → Reassess exception**. Review overdue decisions, conflicting evidence, reported exploitation and incomplete or disputed coverage. A fresh capture of the same identified application, asset, advisory, component, installed version, kind, origin and package scope links to **Earlier exception** when it follows the prior grant. The new assessment requires its own decision even if it used the same scanners. No authority transfers. An absent link means the evidence did not meet those matching conditions. Unknown package scope, repeated identical source bytes and different applications cannot establish a new matching assessment.

Select **Review task** to inspect the source decision. Decline a pending request or reopen a grant needing fresh review. Use **Settings → Search decision history** to inspect the reasons under the source assessment. The local report and exports exclude raw decision text and credentials. CSV and JSON provide the server's `exception_review` explanation and, where applicable, `prior_exception_job` and `prior_exception_index`. Printed summaries include the number requiring review.

### Apply an inherited duration limit

For managed tenants, use the following optional field on the tenant in the private console configuration and on its matching fleet plan. Keep both under the same administrator-controlled revision. The managed console enforces requests and grants. The fleet plan checks accepted decisions when the watcher runs. The isolated demo uses its existing local date controls without these private policies.

```json
"exception_policy": {
  "maximum_days": 30,
  "priorities": {"Urgent": 0, "High": 7},
  "applications": {"billing": 14},
  "assets": {"billing-api-primary": 3}
}
```

Set `maximum_days` to an integer from 0 through 3660. Exact matching priority, application and asset names can reduce the limit. A narrower rule cannot exceed the tenant maximum. The shortest matching limit wins. A zero limit bars requests and grants. Omit the whole field to retain the original date rules. In this example a High finding on billing-api-primary gets three calendar days including the day of the request. A request on January 6 can end no later than January 8, even if the approver waits until January 7. The source task shows the effective limit without identifying other applications.

Restart listeners with the approved configuration after preflight and refresh the watcher plan. A tighter limit leaves the original history intact. A pending request outside the new policy cannot be granted. A historical grant outside the new policy requires review. Reopen it explicitly to record withdrawal. Use a non-sensitive reason, including the relevant policy revision. Check a test tenant before rollout and preserve separate checkpoints per tenant.

**Watcher checks.** Inspect `exception_review` in the fleet report or its private HTML dashboard for changed priority, planning holds, ownership or research, missing current evidence, policy conflicts and renewed assessments. The watcher emits a review notice when a new warning appears. Expiring grants and missed deadlines have distinct notices. An expired request emits `request_expired`, separate from `exception_expired` for a grant. A new job never inherits the old decision. A warning prompts review and cannot itself approve, revoke or close anything. See [fleet notifications](software-assurance.md#advance-reminders-and-a-private-notification-relay).

## Export assessment counts without customer identifiers

In an assessment, open **Reports → Filtered counts only**. Select an
application and priority, then choose **Counts CSV**, **Counts JSON** or
**Print counts**. All three use the same projection. Priority narrows
findings and associated decisions. Application run counts retain all runs
for the selected application. Missing or expired evidence is flagged.
Campaigns are counted once per campaign with matching findings. Where
the decision ledger is available, the report includes overdue items,
exceptions, approvals and review closures. Decisions do not prove fixes.

The count exports omit customer names, dates, snapshot hashes, free text,
codes and other identifying data by construction. Small groups may still
identify teams. Disable browser print headers and footers before saving a
PDF. Retain the private original snapshot and a record of the selection
for reconciliation. The ordinary full exports in the same dialog remain
unfiltered and contain private evidence.
