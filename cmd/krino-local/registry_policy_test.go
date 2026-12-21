package main

import (
	"encoding/json/v2"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/registry"
)

func TestRegistryPolicy(t *testing.T) {
	const exact = `{"id":"east","host":"registry.example","scope":["payments/api"],"interval":900,"mode":"exact"}`
	for _, tc := range []struct {
		role, body string
		want       int
	}{
		{"analyst", exact, 200},
		{"analyst", `{"id":"east","mode":"acr","scope":["team/release"],"interval":600,"host":"releases.azurecr.io"}`, 200},
		{"analyst", `{"id":"east","mode":"acr","scope":["team"],"interval":600,"host":"releases.azurecr.io","listing_host":"other.azurecr.io"}`, 422},
		{"analyst", `{"id":"east","mode":"acr","scope":["team"],"interval":600,"host":"other.example"}`, 422},
		{"analyst", `{"id":"east","mode":"dockerhub","scope":["team"],"interval":600,"host":"registry-1.docker.io","listing_host":"hub.docker.com"}`, 200},
		{"approver", exact, 403},
		{"analyst", strings.Replace(exact, "east", "../tenant", 1), 422},
		{"analyst", strings.Replace(exact, "payments/api", "team/../other", 1), 422},
		{"analyst", strings.Replace(exact, "registry.example", "login:secret@registry.example", 1), 422},
		{"analyst", strings.Replace(exact, "exact", "dockerhub", 1), 422},
		{"analyst", strings.TrimSuffix(exact, "}") + `,"tenant":"wrong"}`, 422},
		{"analyst", strings.TrimSuffix(exact, "}") + `,"credential_file":"secret"}`, 422},
	} {
		r := httptest.NewRequest("POST", "/local/registry-policy", strings.NewReader(tc.body))
		r.Header.Set("X-Local-Role", tc.role)
		r.Header.Set("X-Local-Key", strings.Repeat("f", 64))
		w := httptest.NewRecorder()
		registryPolicy(w, r)
		if w.Code != tc.want || strings.Contains(w.Body.String(), "secret") {
			t.Fatal(w.Code, w.Body.String())
		}
		if w.Code == 200 {
			var out []registry.Connection
			if json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out) != 1 || !out[0].Valid() || out[0].Tenant != "local" || out[0].Credential != "/run/private/east.json" {
				t.Fatal(w.Body.String())
			}
			if strings.Contains(tc.body, `"mode":"acr"`) && (!out[0].Catalog || out[0].CatalogAPI != "acr" || out[0].CatalogCredential != "/run/private/east-list.json" || out[0].CatalogHost != "") {
				t.Fatal("unexpected Azure listing policy")
			}
		}
	}
}
