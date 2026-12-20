package main

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/collect"
	"github.com/radmike78/scanner/pkg/rebase"
)

// Build from plain tar members, independently of the candidate writer.
func TestRebaseOCICommand(t *testing.T) {
	var baseMT = "application/vnd.oci.image."
	marshal := func(value any) []byte {
		raw, err := json.Marshal(value, json.Deterministic(true))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	tarBytes := func(files map[string][]byte) []byte {
		keys := []string{}
		for k := range files {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		var buff bytes.Buffer
		w := tar.NewWriter(&buff)
		for _, k := range keys {
			b := files[k]
			if e := w.WriteHeader(&tar.Header{Name: k, Mode: 0644, Format: tar.FormatUSTAR, Typeflag: tar.TypeReg, Size: int64(len(b))}); e != nil {
				t.Fatal(e)
			}
			if _, e := w.Write(b); e != nil {
				t.Fatal(e)
			}
		}
		if e := w.Close(); e != nil {
			t.Fatal(e)
		}
		return buff.Bytes()
	}
	image := func(release string, app bool) ([]byte, string) {
		files := map[string][]byte{"oci-layout": []byte(`{"imageLayoutVersion":"1.0.0"}`)}
		desc := func(kind string, b []byte) map[string]any {
			hash := fmt.Sprintf("%x", sha256.Sum256(b))
			files["blobs/sha256/"+hash] = b
			return map[string]any{"mediaType": baseMT + kind, "digest": "sha256:" + hash, "size": len(b)}
		}
		base := tarBytes(map[string][]byte{"etc/os-release": []byte("ID=alpine\nVERSION_ID=3.21\n"), "lib/apk/db/installed": []byte("P:sample\nV:" + release + "\n\n")})
		layers := []map[string]any{desc("layer.v1.tar", base)}
		if app {
			layers = append(layers, desc("layer.v1.tar", tarBytes(map[string][]byte{"workspace/message": []byte("kept")})))
		}
		ids := []any{}
		for _, l := range layers {
			ids = append(ids, l["digest"])
		}
		config := desc("config.v1+json", marshal(map[string]any{"os": "linux", "architecture": "arm64", "variant": "v8", "rootfs": map[string]any{"type": "layers", "diff_ids": ids}}))
		image := desc("manifest.v1+json", marshal(map[string]any{"schemaVersion": 2, "mediaType": baseMT + "manifest.v1+json", "config": config, "layers": layers}))
		files["index.json"] = marshal(map[string]any{"schemaVersion": 2, "mediaType": baseMT + "index.v1+json", "manifests": []any{image}})
		return tarBytes(files), image["digest"].(string)
	}
	original, id := image("1.0-r0", true)
	base, from := image("1.0-r0", false)
	replacement, to := image("1.0-r1", false)
	approval := marshal(rebase.Approval{Schema: "krino.rebase/v1", Tenant: "team", Platform: "linux/arm64/v8", Original: id, Base: from, Replacement: to, Issued: time.Now().UTC().Add(-time.Minute), Expires: time.Now().UTC().Add(time.Hour), Changes: []rebase.PackageChange{{Name: "apk/sample", From: "1.0-r0", To: "1.0-r1"}}})
	key, secret, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	input, ledger := t.TempDir(), t.TempDir()
	for _, d := range []string{input, ledger} {
		if e := os.Chmod(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	for file, b := range map[string][]byte{"base.tar": base, "replacement.tar": replacement, "original.tar": original, "approval.json": approval, "approval.sig": ed25519.Sign(secret, approval)} {
		if e := os.WriteFile(filepath.Join(input, file), b, 0400); e != nil {
			t.Fatal(e)
		}
	}
	invoke := func(tenant, out string) error {
		return run([]string{"rebase-oci", "--tenant", tenant, "--input", input, "--authority", hex.EncodeToString(key), "--output", filepath.Join(ledger, out)})
	}
	if invoke("other", "a") == nil {
		t.Fatal("wrong tenant")
	}
	link := filepath.Join(input, "linked")
	if err := os.Link(filepath.Join(input, "original.tar"), link); err != nil {
		t.Fatal(err)
	}
	if invoke("team", "a") == nil {
		t.Fatal("hard-linked input accepted")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 2)
	for _, name := range []string{"a", "b"} {
		go func() {
			if invoke("team", name) == nil {
				done <- name
			} else {
				done <- ""
			}
		}()
	}
	winner, other := <-done, <-done
	if (winner == "") == (other == "") {
		t.Fatal("expected exactly one concurrent success")
	}
	if winner == "" {
		winner = other
	}
	if err := invoke("team", "c"); err == nil {
		t.Fatal("approval replay")
	}
	if list, err := os.ReadDir(ledger); err != nil || len(list) != 2 {
		t.Fatal("expected a single result and a consumption marker")
	}
	if err := invoke("team", winner); err == nil {
		t.Fatal("output overwrite")
	}
	if _, err := os.Stat(filepath.Join(ledger, winner)); err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		file := filepath.Join(ledger, winner, name)
		s, e := os.Stat(file)
		if e != nil || !s.Mode().IsRegular() || s.Mode().Perm() != 0400 {
			t.Fatal("unprotected output")
		}
		b, e := os.ReadFile(file)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	var review rebase.CandidateReview
	if json.Unmarshal(read("review.json"), &review) != nil || review.State != "held" {
		t.Fatal("missing hold")
	}
	a, _, e := collect.OfflineInventory(bytes.NewReader(read("candidate.tar")), review.Candidate, "linux/arm64/v8", 64<<20)
	if e != nil || len(a.Packages) != 1 || a.Packages[0].Version != "1.0-r1" {
		t.Fatal("unexpected output", e)
	}

	// Profile requires independent command-line pinning as well as the
	// construction signature. A correct pin does not authorize a replay.
	profile := []byte(`{"schema":"krino.rebase-profile/v1","tenant":"team","limits":{"layers":2}}`)
	pin := fmt.Sprintf("%x", sha256.Sum256(profile))
	var decision rebase.Approval
	if err := json.Unmarshal(approval, &decision); err != nil {
		t.Fatal(err)
	}
	decision.Schema = "krino.rebase/v2"
	decision.Profile = pin
	approved := marshal(decision)
	v2 := t.TempDir()
	if err := os.Chmod(v2, 0700); err != nil {
		t.Fatal(err)
	}
	for file, b := range map[string][]byte{"base.tar": base, "replacement.tar": replacement, "original.tar": original, "approval.json": approved, "approval.sig": ed25519.Sign(secret, approved), "profile.json": profile} {
		if err := os.WriteFile(filepath.Join(v2, file), b, 0400); err != nil {
			t.Fatal(err)
		}
	}
	invokeProfile := func(profilePin string) error {
		return run([]string{"rebase-oci", "--tenant", "team", "--input", v2, "--authority", hex.EncodeToString(key), "--profile-sha256", profilePin, "--output", filepath.Join(ledger, "private")})
	}
	if invokeProfile("") == nil || invokeProfile("other") == nil {
		t.Fatal("profile approval bypass")
	}
	if err := invokeProfile(pin); err != nil {
		t.Fatal(err)
	}
	winner = "private"
	var newer rebase.CandidateReview
	if json.Unmarshal(read("review.json"), &newer) != nil || newer.Profile != pin || newer.State != "held" || newer.Candidate != review.Candidate {
		t.Fatal("profile output")
	}
	for name, sha := range map[string]string{"original.inventory.json": newer.OriginalInventorySHA, "candidate.inventory.json": newer.CandidateInventorySHA} {
		raw := read(name)
		if fmt.Sprintf("%x", sha256.Sum256(raw)) != sha || bytes.Contains(raw, []byte(`"config":`)) {
			t.Fatal("detached inventory", name)
		}
	}
}
