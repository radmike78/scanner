package report

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

const subjectID = "550e8400-e29b-41d4-a716-446655440001"
const observations = `"observations":[{"uuid":"550e8400-e29b-41d4-a716-446655440002","subjects":[{"type":"inventory-item","subject-uuid":"` + subjectID + `"}]}]`
const link = `"uuid":"550e8400-e29b-41d4-a716-446655440003","related-observations":[{"observation-uuid":"550e8400-e29b-41d4-a716-446655440002"}]`
const metadataOSCAL = `"uuid":"550e8400-e29b-41d4-a716-446655440004","metadata":{"oscal-version":"1.1.3"}`
const assessmentOSCAL = `{"assessment-results":{` + metadataOSCAL + `,"results":[{"uuid":"550e8400-e29b-41d4-a716-446655440005",` + observations + `,"findings":[{` + link + `,"target":{"type":"objective-id","target-id":"ac-1","status":{"state":"not-satisfied"}}}]}]}}`
const poamOSCAL = `{"plan-of-action-and-milestones":{` + metadataOSCAL + `,` + observations + `,"poam-items":[{` + link + `,"description":"private-issue"}]}}`

func TestAttachControls(t *testing.T) {
	s := strings.Replace(baseInventory, `"id":"a"`, `"id":"`+subjectID+`"`, 1)
	for _, tc := range []struct{ format, raw, status string }{
		{"oscal", assessmentOSCAL, "review"},
		{"poam", poamOSCAL, "review"},
		{"xccdf", `<TestResult xmlns="http://checklists.nist.gov/xccdf/1.2"><target>` + subjectID + `</target><rule-result idref="r"><result>fail</result></rule-result></TestResult>`, "automated_fail"},
	} {
		raw, err := AttachControls(strings.NewReader(s), strings.NewReader(tc.raw), tc.format, subjectID)
		if err != nil {
			t.Fatal(err)
		}
		p := readSample(t, raw, "")
		if len(p.Checks) != 1 || p.Checks[0].Status != tc.status || p.Totals.Gaps != 4 || len(p.Findings) != 0 || bytes.Contains(raw, []byte("private-")) || !bytes.Contains(raw, []byte(fmt.Sprintf("%x", sha256.Sum256([]byte(tc.raw))))) {
			t.Fatal(p.Checks)
		}
		if _, err := AttachControls(bytes.NewReader(raw), strings.NewReader(tc.raw), tc.format, subjectID); err == nil {
			t.Fatal("overwrote existing decision")
		}
	}
	for _, v := range []string{strings.Replace(assessmentOSCAL, subjectID, "other", 1), strings.Replace(assessmentOSCAL, "not-satisfied", "unknown", 1), strings.Replace(assessmentOSCAL, "440002", "440099", 1), strings.Replace(assessmentOSCAL, "440002", "440003", 1)} {
		if _, err := AttachControls(strings.NewReader(s), strings.NewReader(v), "oscal", subjectID); err == nil {
			t.Fatal("bad scope or state")
		}
	}
}
