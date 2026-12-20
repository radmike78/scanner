package registry

import (
	"net/http"
	"strconv"
	"time"
)

// Retry one idempotent request on explicit, short throttling only. Never
// follow a server-supplied location, retry a partial response or extend the
// caller's independent deadline, rate limit, bearer or request allowance.
func (r *receiver) read(req *http.Request, until time.Time) (*http.Response, string) {
	for attempt := 0; ; attempt++ {
		if !r.reserve(req.Context()) {
			return nil, incomplete
		}
		if !until.IsZero() && !time.Now().Before(until) {
			return nil, "authentication_failed"
		}
		resp, err := r.client.Do(req)
		if err != nil {
			return nil, "unavailable"
		}
		if resp.StatusCode != http.StatusTooManyRequests {
			return resp, ""
		}
		_ = resp.Body.Close()
		resume, ok := retryAt(resp.Header, time.Now())
		if attempt != 0 || !ok {
			// Don't continue to the next repository after an unresolved
			// throttle. The next scheduled poll gets a fresh budget.
			r.remaining = 0
			return nil, incomplete
		}
		if resume.After(r.next) {
			r.next = resume
		}
	}
}

func retryAt(h http.Header, now time.Time) (time.Time, bool) {
	values := h.Values("Retry-After")
	if len(values) != 1 {
		return time.Time{}, false
	}
	const maxWait = 3 * time.Second
	if seconds, err := strconv.ParseUint(values[0], 10, 8); err == nil {
		delay := time.Duration(seconds) * time.Second
		return now.Add(delay), delay <= maxWait
	}
	when, err := http.ParseTime(values[0])
	return when, err == nil && !when.After(now.Add(maxWait))
}
