package operator

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/privatefile"
	api "github.com/radmike78/scanner/pkg/apis/krino/v1alpha1"
	"github.com/radmike78/scanner/pkg/report"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Numeric UTC cron only. Parse every field even when an earlier field misses.
func cronMatch(expr string, at time.Time) (bool, error) {
	if len(expr) > 256 {
		return false, errHandoff
	}
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return false, errHandoff
	}
	at = at.UTC()
	var hit [5]bool
	for i, value := range []int{at.Minute(), at.Hour(), at.Day(), int(at.Month()), int(at.Weekday())} {
		lo, hi := []int{0, 0, 1, 1, 0}[i], []int{59, 23, 31, 12, 6}[i]
		for part := range strings.SplitSeq(fields[i], ",") {
			span, stride, stepped := strings.Cut(part, "/")
			start, end, step := lo, hi, 1
			var err error
			if stepped {
				step, err = strconv.Atoi(stride)
				if err != nil || step < 1 || step > hi-lo+1 || strings.HasPrefix(stride, "+") {
					return false, errHandoff
				}
			}
			if span != "*" {
				a, b, ranged := strings.Cut(span, "-")
				if !ranged {
					if stepped {
						return false, errHandoff
					}
					b = a
				}
				start, err = strconv.Atoi(a)
				if err != nil || start < lo || strings.HasPrefix(a, "+") {
					return false, errHandoff
				}
				end, err = strconv.Atoi(b)
				if err != nil || end < start || end > hi || strings.HasPrefix(b, "+") {
					return false, errHandoff
				}
			}
			hit[i] = hit[i] || value >= start && value <= end && (value-start)%step == 0
		}
	}
	day := hit[2] || hit[4]
	if strings.Contains(fields[2], "*") || strings.Contains(fields[4], "*") {
		day = hit[2] && hit[4]
	}
	return hit[0] && hit[1] && day && hit[3], nil
}

// Recover a successful handoff after a lost status response. File timestamps
// and unsigned data cannot advance the cursor.
func (h *handoff) published(slot, now time.Time) bool {
	body, err := privatefile.Read(filepath.Join(h.dir, "snapshot.json"), 4<<20)
	if err != nil {
		return false
	}
	sig, err := privatefile.Read(filepath.Join(h.dir, "snapshot.sig"), ed25519.SignatureSize)
	if err != nil {
		return false
	}
	der, err := x509.MarshalPKIXPublicKey(h.key.Public())
	if err != nil {
		return false
	}
	pub := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	p, err := report.VerifyPodSnapshot(body, sig, pub, h.policy, now)
	return err == nil && !p.Captured.Before(slot)
}

func (c *Controller) schedules(ctx context.Context, base string, now time.Time) error {
	h := c.out
	if h == nil || h.scope.ScheduleUID == "" {
		return nil
	}
	items, err := list[api.ScanSchedule](ctx, c, base+"scanschedules", group, "ScanSchedule", 200)
	if err != nil {
		return err
	}
	var s *api.ScanSchedule
	for i := range items {
		if string(items[i].UID) == h.scope.ScheduleUID {
			if s != nil {
				return errHandoff
			}
			s = &items[i]
		}
	}
	if s == nil || s.Namespace != c.namespace || s.Name == "" || s.ResourceVersion == "" || s.DeletionTimestamp != nil {
		return errHandoff
	}
	cond := append([]metav1.Condition(nil), s.Status.Conditions...)
	set(&cond, s.Generation, now, "Ready", "False", "AssessmentPending", "Inventory only. Worker execution and scanner coverage unconfirmed.")
	last := s.Status.LastScheduleTime
	slot := now.UTC().Truncate(time.Minute)
	due, syntax := cronMatch(s.Spec.Schedule, slot)
	tmpl := s.Spec.ScanTemplate
	sels, target := selectors(tmpl, c.namespace)
	_, policyErr := report.ParsePodPolicy(h.policy, now)
	state, reason, message := "Unknown", "Waiting", "Waiting for the next UTC inventory slot."
	var failed bool
	switch {
	case s.Spec.Suspend:
		reason, message = "Suspended", "Inventory handoff suspended."
	case policyErr != nil || s.Generation != h.scope.Generation || syntax != nil || target != nil || tmpl.VerifyFixes != nil || tmpl.FailOn != "" || tmpl.PolicyRef != "" || tmpl.TTLSecondsAfterFinished != nil || len(s.Status.Active) > 0 || last != nil && last.Time.After(slot):
		state, reason, message, failed = "False", "InvalidSchedule", "Check policy, generation, clock and inventory-only schedule.", true
	case !due:
	case last != nil && last.Time.Equal(slot):
		return nil
	default:
		ok := h.published(slot, now)
		if !ok {
			pods, err := inventory(ctx, c)
			ok = err == nil && h.write(ctx, pods, sels, now) == nil
		}
		if ok {
			t := metav1.NewTime(slot)
			last = &t
			state, reason, message = "True", "SignedInventory", "Signed inventory published for this UTC slot."
		} else {
			state, reason, message, failed = "False", "ExportFailed", "Check inventory, selection and handoff storage.", true
		}
	}
	set(&cond, s.Generation, now, "InventoryExported", state, reason, message)
	if last != s.Status.LastScheduleTime || !reflect.DeepEqual(cond, s.Status.Conditions) {
		if c.patch(ctx, "scanschedules", s.ObjectMeta, map[string]any{"conditions": cond, "lastScheduleTime": last}) != nil {
			return errHandoff
		}
	}
	if failed {
		return errHandoff
	}
	return nil
}
