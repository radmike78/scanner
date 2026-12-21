package platform

import (
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

const exceptionRenewal = "A prior exception does not cover this assessment. Review the new evidence separately."
const exceptionChange = "Risk, ownership or advisory evidence changed. Reopen the exception and reassess."

// Fleet projections never accept risk or transfer a decision. Renewal and
// stricter policy can flag a review. Only the source ledger changes grants.
func exceptionCheck(policy report.ExceptionPolicy, task, prior FleetTask, current bool) string {
	const grant = "exception granted"
	const request = "exception"
	if task.State != grant && task.State != request {
		if task.State == "open" || task.State == "inventory lead" {
			if prior.ExceptionReview == exceptionRenewal || prior.Job != task.Job && (prior.State == grant || prior.State == request) {
				return exceptionRenewal
			}
		}
		return ""
	}
	if !current || task.Missing {
		return "Current evidence is unavailable. Refresh before relying on a previous decision."
	}
	if policy.Maximum != nil {
		if task.Requested == nil || !report.InExceptionWindow(policy.Days(task.Identity, task.Priority), *task.Requested, task.Until) {
			return "The requested period is outside the current exception policy. Review the original decision."
		}
	}
	if prior.Job == task.Job && (prior.State == grant || prior.State == request) && sameRequest(prior.Requested, task.Requested) {
		if prior.ExceptionReview == exceptionChange || prior.Priority != task.Priority || prior.Held != task.Held || prior.Research != task.Research || prior.Owner != task.Owner {
			return exceptionChange
		}
	}
	return ""
}

func sameRequest(a, b *time.Time) bool {
	return a == nil && b == nil || a != nil && b != nil && a.Equal(*b)
}
