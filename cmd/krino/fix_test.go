package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	plain "github.com/radmike78/scanner/pkg/explain"
)

// fixStandIns puts a report and a stand-in for ansible-playbook in place
// of the scan and the programs a fix needs.
func fixStandIns(t *testing.T, ansible, podman bool) {
	t.Helper()
	fake := filepath.Join(t.TempDir(), "ansible-playbook")
	script := "#!/bin/sh\n" +
		"echo 'TASK [Build the candidate image] ****'\necho 'changed: [localhost]'\n" +
		"if [ -n \"$KRINO_TEST_FAIL\" ]; then echo 'fatal: [localhost]: FAILED! => {\"changed\": false, \"msg\": \"The update did not fix everything it should have.\"}'; exit 2; fi\n" +
		"echo 'TASK [Say what happened] ****'\necho 'ok: [localhost] => {'\necho '    \"msg\": ['\necho '        \"Fixed image: registry.example/shop/web:1.0-krino-fixed\",'\necho '        \"Not published. Set krino_push_to to publish it.\"'\necho '    ]'\necho '}'\n"
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	tools, scan := fixTools, fixAssess
	t.Cleanup(func() { fixTools, fixAssess = tools, scan })
	fixTools = func() (string, string) {
		a, p := "", ""
		if ansible {
			a = fake
		}
		if podman {
			p = "/usr/bin/true"
		}
		return a, p
	}
	fixAssess = func(_ context.Context, _ []string, _ io.Writer, done func(*plain.Report) error) error {
		return done(uiReport())
	}
}

// What the console does when "Fix this now" is pressed is done from a
// terminal with krino fix: the same playbook, run the same way, recorded
// in the same place.
func TestAFixIsCarriedOutFromATerminal(t *testing.T) {
	fixStandIns(t, true, true)
	dir := t.TempDir()
	image := "registry.example/shop/web:1.0"

	// Without a step, the fixes are listed and nothing is run.
	var out bytes.Buffer
	if err := fixCmd(&out, []string{image, "--allow-root", "--dir", dir}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"1. Update openssl-libs.", "krino fix " + image + " --step N", "These need a person:", "2. Upgrade the application's own library."} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("the list does not say %q:\n%s", want, out.String())
		}
	}
	if _, err := os.Stat(filepath.Join(dir, uiActivityFile)); err == nil {
		t.Fatal("listing the fixes was recorded as if something had been done")
	}

	// With a step, that fix is carried out.
	out.Reset()
	keep := t.TempDir()
	if err := fixCmd(&out, []string{image, "--step", "1", "--allow-root", "--dir", dir, "--keep", keep}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Fix 1: Update openssl-libs.", "Build the candidate image", "Done.", "Fixed image: registry.example/shop/web:1.0-krino-fixed", "Not published."} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("the fix does not say %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "Not published. Set krino_push_to") {
		t.Fatalf("the playbook's own setting was repeated as it stood:\n%s", out.String())
	}
	if names, _ := filepath.Glob(filepath.Join(keep, "*.yml")); len(names) != 1 {
		t.Fatalf("the playbook was not kept where asked: %v", names)
	}
	record, err := os.ReadFile(filepath.Join(dir, uiActivityFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"started a fix", "fix finished", "command line", image + ", step 1"} {
		if !strings.Contains(string(record), want) {
			t.Fatalf("the record does not hold %q:\n%s", want, record)
		}
	}

	// A fix that fails says why, in the playbook's words, and is recorded.
	t.Setenv("KRINO_TEST_FAIL", "1")
	out.Reset()
	err = fixCmd(&out, []string{image, "--step", "1", "--allow-root", "--dir", dir})
	if err == nil || !strings.Contains(err.Error(), "The update did not fix everything it should have.") {
		t.Fatalf("a failed fix said: %v", err)
	}
	if strings.Contains(out.String(), "Done.") {
		t.Fatalf("a failed fix was reported as done:\n%s", out.String())
	}
	record, _ = os.ReadFile(filepath.Join(dir, uiActivityFile))
	if !strings.Contains(string(record), `"failed"`) {
		t.Fatalf("the failure was not recorded:\n%s", record)
	}
}

func TestAFixIsRefusedWhenItCannotBeCarriedOut(t *testing.T) {
	image := "registry.example/shop/web:1.0"
	var out bytes.Buffer

	// A step that needs a person is not run.
	fixStandIns(t, true, true)
	if err := fixCmd(&out, []string{image, "--step", "2", "--allow-root", "--dir", t.TempDir()}); err == nil || !strings.Contains(err.Error(), "needs a person") {
		t.Fatalf("a fix that needs a person said: %v", err)
	}
	if err := fixCmd(&out, []string{image, "--step", "9", "--allow-root", "--dir", t.TempDir()}); err == nil || !strings.Contains(err.Error(), "no fix 9") {
		t.Fatalf("a fix that is not there said: %v", err)
	}

	// Without Ansible nothing is started, and the list still works.
	fixStandIns(t, false, true)
	dir := t.TempDir()
	if err := fixCmd(&out, []string{image, "--step", "1", "--allow-root", "--dir", dir}); err == nil || !strings.Contains(err.Error(), "install Ansible") {
		t.Fatalf("without Ansible it said: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, uiActivityFile)); err == nil {
		t.Fatal("a fix that was never started was recorded")
	}
	if err := fixCmd(&out, []string{image, "--allow-root", "--dir", dir}); err != nil {
		t.Fatalf("the list needs Ansible: %v", err)
	}

	// Krino does not run fixes as root unless it is told to.
	if os.Geteuid() == 0 {
		if err := fixCmd(&out, []string{image, "--step", "1"}); err == nil || !strings.Contains(err.Error(), "does not run as root") {
			t.Fatalf("as root it said: %v", err)
		}
	}
}
