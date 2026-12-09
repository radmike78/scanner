package updateinfo

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const sample = `<?xml version="1.0" encoding="UTF-8"?>
<updates>
 <update author="linux@amazon.com" from="linux@amazon.com" status="final" type="security" version="1.4">
  <id>ALAS2023-2024-512</id><title>Amazon Linux 2023 - ALAS2023-2024-512: important priority package update for openssl</title>
  <issued date="2024-02-15 00:00:00" /><severity>important</severity>
  <references>
   <reference href="https://access.redhat.com/security/cve/CVE-2023-5678" id="CVE-2023-5678" title="" type="cve" />
   <reference href="https://access.redhat.com/security/cve/CVE-2023-6129" id="CVE-2023-6129" title="" type="cve" />
  </references>
  <pkglist><collection short="amazonlinux">
   <package arch="x86_64" epoch="1" name="openssl-libs" release="1.amzn2023.0.12" version="3.0.8"><filename>x</filename></package>
   <package arch="aarch64" epoch="1" name="openssl-libs" release="1.amzn2023.0.12" version="3.0.8"><filename>x</filename></package>
   <package arch="src" epoch="1" name="openssl" release="1.amzn2023.0.12" version="3.0.8"><filename>x</filename></package>
  </collection></pkglist>
 </update>
 <update from="updates@fedoraproject.org" status="stable" type="security" version="2.0">
  <id>FEDORA-2026-6215e65f6c</id><title>python-idna-3.10-2.fc43</title><severity>Moderate</severity>
  <description>Update to the latest version to bring fixes for CVE-2026-45409 and CVE-2024-3651 into the stable releases.</description>
  <references><reference href="https://bugzilla.redhat.com/show_bug.cgi?id=2498560" id="2498560" type="bugzilla" title="CVE-2026-45409 python-idna: idna: Denial of Service [fedora-all]"/></references>
  <pkglist><collection short="F43"><package name="python3-idna" version="3.10" release="2.fc43" epoch="0" arch="noarch"/></collection></pkglist>
 </update>
 <update from="updates@fedoraproject.org" status="stable" type="bugfix" version="2.0">
  <id>FEDORA-2026-1</id><title>bash</title><description>Unrelated: see also CVE-2014-6271 history.</description>
  <pkglist><collection><package name="bash" version="5.2" release="1.fc43" epoch="0" arch="x86_64"/></collection></pkglist>
 </update>
</updates>`

func TestParse(t *testing.T) {
	advs, err := Parse(strings.NewReader(sample))
	if err != nil || len(advs) != 3 {
		t.Fatalf("%d %v", len(advs), err)
	}
	a := advs[0]
	if a.ID != "ALAS2023-2024-512" || a.Severity != "important" || strings.Join(a.CVEs, ",") != "CVE-2023-5678,CVE-2023-6129" ||
		len(a.Packages) != 1 || a.Packages[0].EVR() != "1:3.0.8-1.amzn2023.0.12" {
		t.Errorf("amazon: %+v", a)
	}
	// Fedora: CVEs from bugzilla titles and, for security updates, the text.
	if f := advs[1]; strings.Join(f.CVEs, ",") != "CVE-2026-45409,CVE-2024-3651" || f.Packages[0].EVR() != "3.10-2.fc43" {
		t.Errorf("fedora: %+v", f)
	}
	// A bug-fix update's text mentioning a CVE is not a fix for it.
	if len(advs[2].CVEs) != 0 {
		t.Errorf("bugfix CVEs %v", advs[2].CVEs)
	}
}

func TestFetchVerifiesTheChecksum(t *testing.T) {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(sample))
	zw.Close()
	sum := sha256.Sum256(gz.Bytes())
	good := hex.EncodeToString(sum[:])
	checksum := good
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mirror.list":
			fmt.Fprintf(w, "https://%s/repo/\n", r.Host)
		case "/repo/repodata/repomd.xml":
			fmt.Fprintf(w, `<repomd><data type="primary"><location href="repodata/p.xml.gz"/></data><data type="updateinfo"><checksum type="sha256">%s</checksum><location href="repodata/u.xml.gz"/></data></repomd>`, checksum)
		case "/repo/repodata/u.xml.gz":
			w.Write(gz.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	repo := Repo{Base: srv.URL + "/repo/"}
	advs, err := Fetch(context.Background(), srv.Client(), repo)
	if err != nil || len(advs) != 3 {
		t.Fatalf("%d %v", len(advs), err)
	}
	checksum = strings.Repeat("0", 64)
	if _, err := Fetch(context.Background(), srv.Client(), repo); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("tampered file accepted: %v", err)
	}
	// A release moved to the archive is found there.
	checksum = good
	if advs, err := Fetch(context.Background(), srv.Client(), Repo{Base: srv.URL + "/gone/", Fallback: srv.URL + "/repo/"}); err != nil || len(advs) != 3 {
		t.Fatalf("fallback: %d %v", len(advs), err)
	}
}

func TestFetchBodhi(t *testing.T) {
	pages := []string{
		`{"pages": 2, "updates": [{"alias": "FEDORA-2026-1", "title": "dnf5-5.2.18.0-6.fc43", "severity": "medium", "notes": "fixes CVE-2026-111253",
		  "builds": [{"nvr": "dnf5-5.2.18.0-6.fc43", "epoch": 0, "type": "rpm"}, {"nvr": "flatpak-thing-1-1", "type": "flatpak"}], "bugs": []}]}`,
		`{"pages": 2, "updates": [{"alias": "FEDORA-2026-2", "title": "tpm2-tss", "notes": "Update to 4.1.7",
		  "builds": [{"nvr": "tpm2-tss-4.1.7-1.fc43", "epoch": 0}], "bugs": [{"title": "CVE-2026-1000 tpm2-tss: overflow [fedora-all]"}]},
		 {"alias": "FEDORA-2026-3", "title": "perl", "notes": "x", "builds": [{"nvr": "perl-Foo-Bar-1.0-2.fc43", "epoch": 4}], "bugs": []}]}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("releases") != "F43" || q.Get("type") != "security" || q.Get("status") != "stable" {
			http.Error(w, "bad query", 400)
			return
		}
		p := q.Get("page")
		w.Write([]byte(pages[map[string]int{"1": 0, "2": 1}[p]]))
	}))
	defer srv.Close()
	advs, err := FetchBodhi(context.Background(), srv.Client(), srv.URL+"/", "43")
	if err != nil || len(advs) != 3 {
		t.Fatalf("%d %v", len(advs), err)
	}
	got := []string{}
	for _, a := range advs {
		var p []string
		for _, k := range a.Packages {
			p = append(p, k.Name+"@"+k.EVR())
		}
		got = append(got, a.ID+" "+strings.Join(a.CVEs, ",")+" "+strings.Join(p, ","))
	}
	want := "FEDORA-2026-1 CVE-2026-111253 dnf5@5.2.18.0-6.fc43|FEDORA-2026-2 CVE-2026-1000 tpm2-tss@4.1.7-1.fc43|FEDORA-2026-3  perl-Foo-Bar@4:1.0-2.fc43"
	if strings.Join(got, "|") != want {
		t.Fatalf("\n%s\n%s", strings.Join(got, "|"), want)
	}
}
