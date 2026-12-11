package tasknav

import "testing"

func TestSearch(t *testing.T) {
	for _, tc := range []struct {
		query string
		want  string
	}{
		{"scan container", "scan"},
		{"VM", "scan"},
		{"AI model", "scan"},
		{"STIG", "compliance"},
		{"rollback", "verify"},
		{"SBOM", "inventory"},
	} {
		got := Search(tc.query)
		if len(got) != 1 || got[0].ID != tc.want {
			t.Errorf("Search(%q) = %v; want %s", tc.query, got, tc.want)
		}
	}
	if len(Search("")) != 4 || len(Search("unrecognizedxyz")) != 0 {
		t.Fatal("unexpected default or unknown query results")
	}
}
