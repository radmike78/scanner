package child

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOutputFixture(t *testing.T) {
	switch os.Getenv("KRINO_LOCAL_TEST_CHILD") {
	case "stdin":
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			os.Exit(2)
		}
		fmt.Print(string(b))
	case "reply":
		fmt.Print(strings.Repeat("x", 4097))
	case "stdout":
		fmt.Print(strings.Repeat("x", maxOutput+1))
	case "stderr":
		fmt.Fprint(os.Stderr, strings.Repeat("y", maxOutput+1))
	case "failure":
		fmt.Fprint(os.Stderr, "sensitive-fixture")
		os.Exit(5)
	default:
		return
	}
	os.Exit(0)
}
func TestChildBoundary(t *testing.T) {
	if _, err := Resolve("./plugin"); err == nil {
		t.Fatal("relative program")
	}
	unsafe := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(unsafe, []byte("fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unsafe, 0770); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(unsafe); err == nil {
		t.Fatal("shared program")
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"stdout", "stderr", "failure"} {
		out, err := Capture(t.Context(), bin, []string{"-test.run=^TestOutputFixture$"}, []string{"KRINO_LOCAL_TEST_CHILD=" + mode})
		if err == nil || len(out) != 0 || strings.Contains(err.Error(), "sensitive-fixture") {
			t.Fatal("unsafe output", mode)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Capture(ctx, bin, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestPrivateExchange(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"stdin", "reply", "failure", "stderr"} {
		got, err := Exchange(t.Context(), bin, []string{"-test.run=^TestOutputFixture$"}, []string{"KRINO_LOCAL_TEST_CHILD=" + mode}, []byte("private"))
		if mode == "stdin" {
			if err != nil || string(got) != "private" {
				t.Fatal("lost message", err)
			}
		} else if err == nil || len(got) != 0 {
			t.Fatal("unsafe reply", mode)
		}
	}
	for _, b := range [][]byte{nil, make([]byte, 1025)} {
		if _, err := Exchange(t.Context(), bin, nil, nil, b); err == nil {
			t.Fatal("invalid input")
		}
	}
}
