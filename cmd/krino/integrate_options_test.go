package main

import (
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/integrate"
)

func TestIntegrationErrorRedaction(t *testing.T) {
	for _, flag := range []string{"--secret", "--set"} {
		err := integrateAdd([]string{"registry", "lab", flag, "accidental-value"})
		if err == nil || strings.Contains(err.Error(), "accidental-value") {
			t.Fatal("unredacted option error")
		}
	}
}

func TestRegistryCheckBindsImageToEndpoint(t *testing.T) {
	s := integrate.Store{Path: filepath.Join(t.TempDir(), "store.json")}
	in := integrate.Integration{Name: "test", Kind: integrate.KindRegistry, Endpoint: "a.invalid", Settings: map[string]string{"test_image": "b.invalid/example/app:1", "anonymous": "true"}}
	if err := s.Put(in); err != nil {
		t.Fatal(err)
	}
	if err := checkRegistry(t.Context(), io.Discard, s, in); err == nil || !strings.Contains(err.Error(), "test image must") {
		t.Fatal("cross-registry test accepted")
	}
}
