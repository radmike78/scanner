package plan

import "testing"

func TestCombinePins(t *testing.T) {
	data := []byte("one==1.0.0\ntwo==2.0.0\n")
	s := SourceInput{"requirements.txt", fingerprint(data)}
	a := *s.Preview(data, "pypi", "one", "1.0.0", "10.0.0")
	b := *s.Preview(data, "pypi", "two", "2.0.0", "2.0.12")
	set := s.Combine(data, []Edit{b, a, a})
	if set == nil || len(set.Edits) != 2 || set.Candidate != fingerprint([]byte("one==10.0.0\ntwo==2.0.12\n")) || !s.Matches(data) {
		t.Fatal(set)
	}
	other := *s.Preview(data, "pypi", "two", "2.0.0", "2.0.13")
	if s.Combine(data, []Edit{b, other}) != nil || s.Combine(append(data, ' '), []Edit{a}) != nil {
		t.Fatal("conflicting or substituted input")
	}
	a.Candidate = b.Candidate
	if s.Combine(data, []Edit{a}) != nil {
		t.Fatal("substituted candidate")
	}
}
