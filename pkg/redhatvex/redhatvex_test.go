package redhatvex

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

// doc builds a VEX document shaped like Red Hat's (CVE-2023-4156, gawk):
// products with CPEs, components with purls, relationships joining them,
// and the unfixed states as remediations.
func doc(cve, pkg string, extra string) string {
	return fmt.Sprintf(`{
 "document": {"tracking": {"id": %[1]q}},
 "product_tree": {
  "branches": [{"category": "vendor", "name": "Red Hat", "branches": [
   {"category": "product_family", "name": "RHEL", "branches": [
    {"category": "product_name", "name": "Red Hat Enterprise Linux 7", "product": {"product_id": "red_hat_enterprise_linux_7", "product_identification_helper": {"cpe": "cpe:/o:redhat:rhel_els:7"}}},
    {"category": "product_name", "name": "Red Hat Enterprise Linux 9", "product": {"product_id": "red_hat_enterprise_linux_9", "product_identification_helper": {"cpe": "cpe:/o:redhat:enterprise_linux:9"}}},
    {"category": "product_name", "name": "Red Hat OpenShift AI", "product": {"product_id": "rhoai", "product_identification_helper": {"cpe": "cpe:/a:redhat:openshift_ai"}}}]},
   {"category": "product_version", "name": "%[2]s.src", "product": {"product_id": "%[2]s.src", "product_identification_helper": {"purl": "pkg:rpm/redhat/%[2]s?arch=src"}}},
   {"category": "product_version", "name": "%[2]s", "product": {"product_id": "%[2]s", "product_identification_helper": {"purl": "pkg:rpm/redhat/%[2]s"}}},
   {"category": "product_version", "name": "nodejs:18/nodejs", "product": {"product_id": "nodejs:18/nodejs", "product_identification_helper": {"purl": "pkg:rpm/redhat/nodejs?rpmmod=nodejs:18:9020020240322155241:rhel9"}}},
   {"category": "product_version", "name": "rhoai/dashboard", "product": {"product_id": "rhoai/dashboard", "product_identification_helper": {"purl": "pkg:oci/dashboard?repository_url=registry.redhat.io/rhoai/dashboard"}}}]}],
  "relationships": [
   {"full_product_name": {"product_id": "red_hat_enterprise_linux_7:%[2]s.src"}, "product_reference": "%[2]s.src", "relates_to_product_reference": "red_hat_enterprise_linux_7"},
   {"full_product_name": {"product_id": "red_hat_enterprise_linux_9:%[2]s"}, "product_reference": "%[2]s", "relates_to_product_reference": "red_hat_enterprise_linux_9"},
   {"full_product_name": {"product_id": "red_hat_enterprise_linux_9:nodejs:18/nodejs"}, "product_reference": "nodejs:18/nodejs", "relates_to_product_reference": "red_hat_enterprise_linux_9"},
   {"full_product_name": {"product_id": "rhoai:rhoai/dashboard"}, "product_reference": "rhoai/dashboard", "relates_to_product_reference": "rhoai"}]
 },
 "vulnerabilities": [{
  "cve": %[1]q, "title": "%[2]s: heap out of bound read",
  "product_status": {
   "known_affected": ["red_hat_enterprise_linux_7:%[2]s.src", "red_hat_enterprise_linux_9:%[2]s", "red_hat_enterprise_linux_9:nodejs:18/nodejs", "rhoai:rhoai/dashboard"]%[3]s
  },
  "remediations": [
   {"category": "no_fix_planned", "details": "Out of support scope", "product_ids": ["red_hat_enterprise_linux_7:%[2]s.src"]},
   {"category": "none_available", "details": "Fix deferred", "product_ids": ["red_hat_enterprise_linux_9:%[2]s"]}],
  "threats": [{"category": "impact", "details": "Low", "product_ids": ["red_hat_enterprise_linux_7:%[2]s.src", "red_hat_enterprise_linux_9:%[2]s"]}],
  "scores": [{"cvss_v3": {"vectorString": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:H"}, "products": ["red_hat_enterprise_linux_9:%[2]s"]}]
 }]}`, cve, pkg, extra)
}

func TestParse(t *testing.T) {
	cve, rec, err := Parse(strings.NewReader(doc("CVE-2023-4156", "gawk", "")))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rec.Rows() {
		got = append(got, fmt.Sprintf("%s|%s|src=%v|%s|%s|%s|%s", r.Product, r.Package, r.Source, r.Module, r.State, r.Impact, r.CVSS))
	}
	want := []string{
		"enterprise_linux:7|gawk|src=true||out_of_support|Low|",
		"enterprise_linux:9|gawk|src=false||fix_deferred|Low|CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:H",
		"enterprise_linux:9|nodejs|src=false|nodejs:18|affected||",
	}
	if cve != "CVE-2023-4156" || rec.Title != "gawk: heap out of bound read" || strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("%s %q\n%s", cve, rec.Title, strings.Join(got, "\n"))
	}
}

func archive(t *testing.T, docs map[string]string) []byte {
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	for name, body := range docs {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	tw.Close()
	var zb bytes.Buffer
	zw, _ := zstd.NewWriter(&zb)
	zw.Write(tb.Bytes())
	zw.Close()
	return zb.Bytes()
}

func TestBuildThenUpdateIncrementally(t *testing.T) {
	files := map[string]string{
		"archive_latest.txt":      "csaf_vex_2026-12-01.tar.zst\n",
		"changes.csv":             "",
		"deletions.csv":           "",
		"2023/cve-2023-4156.json": doc("CVE-2023-4156", "gawk", ""),
		"csaf_vex_2026-12-01.tar.zst": string(archive(t, map[string]string{
			"2023/cve-2023-4156.json": doc("CVE-2023-4156", "gawk", ""),
			"2024/cve-2024-0001.json": doc("CVE-2024-0001", "zlib", ""),
			"2024/cve-2024-0002.json": doc("CVE-2024-0002", "bzip2", ""),
		})),
	}
	var requests []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		requests = append(requests, name)
		b, ok := files[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(b))
	}))
	defer srv.Close()
	dir := t.TempDir()
	opt := Options{Base: srv.URL + "/"}

	res, err := Update(context.Background(), dir, opt)
	if err != nil || !res.Rebuilt {
		t.Fatalf("%+v %v", res, err)
	}
	ix, _ := loadFull(dir)
	if len(ix.CVEs) != 3 || len(ix.Lookup("zlib")) != 2 {
		t.Fatalf("built %d CVEs", len(ix.CVEs))
	}

	// A day later: one document changed (gawk now fixed everywhere, so no
	// unfixed rows) and one deleted. Only those are fetched.
	files["2023/cve-2023-4156.json"] = strings.Replace(doc("CVE-2023-4156", "gawk", ""), `"known_affected": [`, `"fixed": [], "known_affected": [], "x": [`, 1)
	files["changes.csv"] = `"2023/cve-2023-4156.json","2026-12-02T10:00:00+00:00"` + "\n" + `"2022/cve-2022-0001.json","2026-11-20T10:00:00+00:00"` + "\n"
	files["deletions.csv"] = `"2024/cve-2024-0002.json","2026-12-02T11:00:00+00:00"` + "\n"
	requests = nil
	res, err = Update(context.Background(), dir, opt)
	if err != nil || res.Rebuilt || res.Changed != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	for _, r := range requests {
		if strings.HasSuffix(r, ".tar.zst") || r == "2022/cve-2022-0001.json" {
			t.Errorf("fetched %s, which predates the index", r)
		}
	}
	ix, _ = loadFull(dir)
	if _, ok := ix.CVEs["CVE-2023-4156"]; ok {
		t.Error("a CVE with nothing unfixed left should leave the index")
	}
	if _, ok := ix.CVEs["CVE-2024-0002"]; ok {
		t.Error("a deleted document should leave the index")
	}
	if !ix.Through.Equal(time.Date(2026, 12, 2, 11, 0, 0, 0, time.UTC)) {
		t.Errorf("through %s", ix.Through)
	}

	// Within MaxAge nothing is fetched at all.
	requests = nil
	if _, err := Update(context.Background(), dir, Options{Base: srv.URL + "/", MaxAge: time.Hour}); err != nil || len(requests) != 0 {
		t.Fatalf("fresh index refetched: %v %v", requests, err)
	}
}

// The matching form and the update form agree.
func TestCompactLoadMatchesRecords(t *testing.T) {
	dir := t.TempDir()
	_, rec, _ := Parse(strings.NewReader(doc("CVE-2023-4156", "gawk", "")))
	ix := &Index{Version: indexVersion, CVEs: map[string]Record{"CVE-2023-4156": rec}}
	if err := ix.save(dir); err != nil {
		t.Fatal(err)
	}
	m, err := Load(dir)
	if err != nil || m.Len() != 1 || m.CVEs != nil {
		t.Fatalf("%v %d", err, m.Len())
	}
	refs := m.Lookup("gawk")
	if len(refs) != 2 || refs[0].CVE != "CVE-2023-4156" || refs[0].Title != "gawk: heap out of bound read" {
		t.Fatalf("%+v", refs)
	}
	var states []string
	for _, r := range refs {
		states = append(states, fmt.Sprintf("%s/%v/%s", r.Product, r.Source, r.State))
	}
	if got := strings.Join(states, " "); got != "enterprise_linux:7/true/out_of_support enterprise_linux:9/false/fix_deferred" && got != "enterprise_linux:9/false/fix_deferred enterprise_linux:7/true/out_of_support" {
		t.Fatal(got)
	}
}
