package plan

import (
	"bytes"
	"encoding/json/v2"
	"strings"
	"testing"
)

func TestLinuxProjects(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	newDigest := "sha256:" + strings.Repeat("b", 64)
	for _, example := range []struct {
		manager, command, pkg, separator, original, candidate, retained string
	}{
		{"dnf", "dnf install -y", "libxml2", "-", "2.9.13-5.el9_3", "2.9.13-6.el9_3", "zlib-1.2.11-40.el9"},
		{"microdnf", "microdnf install -y", "openssl-libs", "-", "1:3.0.7-27.el9_3.0", "1:3.0.7-27.el9_3.1", "zlib-1.2.11-40.el9"},
		{"apt", "apt-get update && apt-get install -y --no-install-recommends", "libssl3", "=", "3.0.2-0ubuntu1.9", "3.0.2-0ubuntu1.10", "zlib1g=1:1.2.11.dfsg-2ubuntu9"},
		{"apt", "apt-get update && apt-get install -y --no-install-recommends", "passwd", "=", "1:4.13+dfsg1-1+deb12u1", "1:4.13+dfsg1-1+deb12u2", "zlib1g=1:1.2.13.dfsg-1"},
		{"apk", "apk add --no-cache", "libcrypto3", "=", "3.3.1-r1", "3.3.1-r10", "zlib=1.3.1-r2"},
	} {
		t.Run(example.manager+example.pkg, func(t *testing.T) {
			makeRecipe := func(d, v string) string {
				return "FROM reg.example/team/project@" + d + "\nRUN " + example.command + " " + example.retained + " " + example.pkg + example.separator + v + "\nUSER 1001:1001\n"
			}
			original := makeRecipe(digest, example.original)
			pair := [2]string{example.original, example.candidate}
			targets := map[string][2]string{"FROM": {digest, newDigest}, example.pkg: pair}
			sources := map[string][]byte{"Containerfile": []byte(original)}
			p, out, err := CoordinateLinux(sources, targets)
			if err != nil {
				t.Fatal(err)
			}
			if p.Manager != example.manager || p.Base != targets["FROM"] || p.Direct[example.pkg] != pair || len(p.Direct) != 2 || len(p.Files) != 1 || len(p.Files[0].Edits) != 2 {
				t.Fatal(p)
			}
			result := out["Containerfile"]
			if string(result) != makeRecipe(newDigest, example.candidate) || fingerprint(result) != p.Files[0].Candidate || string(sources["Containerfile"]) != original || p.TransactionSHA256 != "" {
				t.Fatal(p)
			}
			if replay := p.Files[0].Combine(sources["Containerfile"], p.Files[0].Edits); replay == nil || replay.Candidate != p.Files[0].Candidate {
				t.Fatal("failed replay")
			}
		})
	}
	base := "FROM reg.example/team/project@" + digest
	build := map[string][]byte{"Dockerfile": []byte(base)}
	_, out, err := CoordinateLinux(build, map[string][2]string{"FROM": {digest, newDigest}})
	if err != nil || string(out["Dockerfile"]) != strings.Replace(base, digest, newDigest, 1) {
		t.Fatal(err)
	}
}

func TestLinuxRejectAmbiguous(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	base := "FROM registry.access.redhat.com/ubi9/ubi-minimal@" + digest + "\n"
	pkg := "RUN microdnf install -y openssl-libs-1:3.0.7-27.el9_3.0"
	pins := [2]string{"1:3.0.7-27.el9_3.0", "1:3.0.7-27.el9_3.1"}
	reject := func(name, recipe string, pair [2]string) {
		t.Helper()
		p, out, err := CoordinateLinux(map[string][]byte{"Containerfile": []byte(recipe)}, map[string][2]string{name: pair})
		if err == nil || p != nil || out != nil {
			t.Fatal("accepted invalid request", recipe, pair)
		}
	}
	for _, recipe := range []string{
		base + pkg + "\nRUN true", base + pkg + "\nUSER root\nRUN false", base + pkg + "\n" + pkg, base + pkg + " openssl-libs-1:3.0.7-27.el9_3.0", base + pkg + " --nogpgcheck",
		base + pkg + " && true", base + pkg + "\nFROM scratch", base + pkg + "\x00", base + pkg + "\nUSER root;id", base + pkg + "\nUSER root\nUSER 1001",
		base + pkg + " http://example.org/abc", "FROM registry.example/db:latest\n" + pkg, "FROM ubi@" + digest + "\n" + pkg,
		strings.Replace(base, "@", ":latest@", 1) + pkg, base + pkg + " \x00", base + pkg + " " + strings.Repeat("a", 129<<10),
		"FROM\n" + pkg, "", base + pkg + " zlib-1.2.11-40.el8",
	} {
		reject("openssl-libs", recipe, pins)
	}
	for _, next := range []string{pins[0], "1:3.0.7-28.el8", "3.0.7-99.el9", "1:3.0.7-26.el9", "1:3.0.7-28.el9_3;true", "1:3.0.7-28.el9\nRUN true", "1:3.0.7", "1:3.0.7-28.el90", "1:3.0.7-28.el9.x86_64"} {
		reject("openssl-libs", base+pkg, [2]string{pins[0], next})
	}
	reject("openssl", base+pkg, pins)
	reject("openssl-libs", base+pkg, [2]string{"1:3.0.7-26.el9", pins[1]})
	reject("FROM", base+pkg, [2]string{digest, digest})
	reject("FROM", base+pkg, [2]string{digest, strings.Repeat("a", 64)})
	for _, name := range []string{"../Containerfile", "Dockerfile", "linux-transaction.json"} {
		_, _, err := CoordinateLinux(map[string][]byte{"Containerfile": []byte(base + pkg), name: []byte(base + pkg)}, map[string][2]string{"openssl-libs": pins})
		if err == nil {
			t.Fatal(name)
		}
	}
}

func TestLinuxTransaction(t *testing.T) {
	before := "FROM registry.example/team/base@sha256:" + strings.Repeat("d", 64) + "\nRUN dnf upgrade -y zlib-1.2.11-40.el9 xz-libs-5.2.5-8.el9\n"
	after := strings.NewReplacer("40.el9", "41.el9", "8.el9", "9.el9").Replace(before)
	source := map[string][]byte{"Containerfile": []byte(before)}
	targets := map[string][2]string{"zlib": {"1.2.11-40.el9", "1.2.11-41.el9"}, "xz-libs": {"5.2.5-8.el9", "5.2.5-9.el9"}}
	info := func() linuxTransaction {
		return linuxTransaction{
			Source: fingerprint([]byte(before)), Candidate: fingerprint([]byte(after)), Manager: "dnf",
			Original: map[string][2]string{"zlib": {targets["zlib"][0], "x86_64"}, "xz-libs": {targets["xz-libs"][0], "x86_64"}, "bash": {"5.1.8-9.el9", "x86_64"}},
			Result:   map[string][2]string{"zlib": {targets["zlib"][1], "x86_64"}, "xz-libs": {targets["xz-libs"][1], "x86_64"}, "bash": {"5.1.8-9.el9", "x86_64"}},
		}
	}
	encode := func(d linuxTransaction) []byte {
		raw, err := json.Marshal(d, json.Deterministic(true))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := encode(info())
	source["linux-transaction.json"] = raw
	p, out, err := CoordinateLinux(source, targets)
	if err != nil || p.TransactionSHA256 != fingerprint(raw) || p.ComparedPackages != 3 || string(out["Containerfile"]) != after {
		t.Fatal(p, err)
	}
	reject := func(body []byte) {
		t.Helper()
		source["linux-transaction.json"] = body
		if p, out, err := CoordinateLinux(source, targets); p != nil || out != nil || err == nil {
			t.Fatal("failed open", string(body))
		}
	}
	for _, f := range []func(*linuxTransaction){
		func(t *linuxTransaction) { t.Manager = "microdnf" },
		func(t *linuxTransaction) { t.Source = t.Candidate },
		func(t *linuxTransaction) { t.Candidate = t.Source },
		func(t *linuxTransaction) { t.Result["xz-libs"] = t.Original["xz-libs"] },
		func(t *linuxTransaction) { t.Result["zlib"] = [2]string{targets["zlib"][1], "aarch64"} },
		func(t *linuxTransaction) { delete(t.Result, "zlib"); delete(t.Original, "zlib") },
		func(t *linuxTransaction) { delete(t.Result, "bash") },
		func(t *linuxTransaction) { t.Result["other"] = t.Result["bash"]; delete(t.Result, "bash") },
		func(t *linuxTransaction) { t.Result["bash"] = [2]string{"5.1.8-10.el9", "x86_64"} },
	} {
		input := info()
		f(&input)
		reject(encode(input))
	}
	reject(bytes.Replace(raw, []byte("{"), []byte(`{"manager":"dnf",`), 1))
	reject(bytes.Replace(raw, []byte("{"), []byte(`{"verified":true,`), 1))
}

func TestLinuxQueryComparison(t *testing.T) {
	base := "FROM registry.example/ubi9/ubi@sha256:" + strings.Repeat("b", 64) + "\n"
	for _, row := range []struct{ cmd, pkg, old, next, prefix, suffix string }{
		{"RUN dnf install -y xz-libs-", "xz-libs", "5.2.5-8.el9", "5.2.5-9.el9", "xz-libs:x86_64\t0:", "\n"},
		{"RUN apt-get update && apt-get install -y --no-install-recommends passwd=", "passwd", "1:4.13+dfsg1-1+deb12u1", "1:4.13+dfsg1-1+deb12u2", "passwd:amd64\t", "\tinstalled\tok\n"},
	} {
		recipe := func(ver string) []byte { return []byte(base + row.cmd + ver + "\n") }
		query := func(ver string) string {
			return "recipe_sha256\t" + fingerprint(recipe(ver)) + "\n" + row.prefix + ver + row.suffix
		}
		before, after := query(row.old), query(row.next)
		inputs := map[string][]byte{"Containerfile": recipe(row.old), "before.tsv": []byte(before), "after.tsv": []byte(after)}
		targets := map[string][2]string{row.pkg: {row.old, row.next}}
		p, out, err := CoordinateLinux(inputs, targets)
		if err != nil || p.ComparedPackages != 1 || !bytes.Equal(out["Containerfile"], recipe(row.next)) {
			t.Fatal(p, err)
		}
		for _, bad := range []string{before, strings.TrimSuffix(after, "\n"), after + row.prefix + row.next + row.suffix, strings.NewReplacer("0:", "", "installed", "half-installed").Replace(after), strings.Replace(after, row.next, row.old, 1)} {
			inputs["after.tsv"] = []byte(bad)
			if _, _, err := CoordinateLinux(inputs, targets); err == nil {
				t.Fatal("accepted inconsistent package query", bad)
			}
		}
		delete(inputs, "after.tsv")
		if _, _, err := CoordinateLinux(inputs, targets); err == nil {
			t.Fatal("accepted incomplete query")
		}
	}
}
