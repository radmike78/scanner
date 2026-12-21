package main

import (
	"encoding/json/v2"
	"io"
	"net/http"

	"github.com/radmike78/scanner/internal/imageaudit"
	"github.com/radmike78/scanner/pkg/registry"
)

// Validate a discovery-only policy for administrator review. No browser
// input chooses a local path, reads a credential or initiates a connection.
func registryPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Local-Role") != "analyst" || !imageaudit.Pin.MatchString(r.Header.Get("X-Local-Key")) {
		http.Error(w, "Analyst key required", 403)
		return
	}
	var in struct {
		ID          string   `json:"id"`
		Host        string   `json:"host"`
		Scope       []string `json:"scope"`
		Interval    int      `json:"interval"`
		Mode        string   `json:"mode"`
		ListingHost string   `json:"listing_host"`
		Project     string   `json:"project"`
	}
	b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if e != nil || json.Unmarshal(b, &in, json.RejectUnknownMembers(true)) != nil || in.Mode == "" {
		http.Error(w, "Use only registry metadata and scope. Keep the request under 4 KiB.", 422)
		return
	}
	stem := "/run/private/" + in.ID
	c := registry.Connection{ID: in.ID, Tenant: "local", Host: in.Host, Repositories: in.Scope, Interval: in.Interval, Page: 50, Rate: 5,
		Credential: stem + ".json", CA: stem + ".pem", Catalog: in.Mode != "exact", CatalogHost: in.ListingHost, CatalogProject: in.Project}
	if c.Catalog && in.Mode != "distribution" {
		c.CatalogAPI = in.Mode
		c.CatalogCredential = stem + "-list.json"
	}
	if !c.Valid() {
		http.Error(w, "Check the registry host, unique repository paths and provider listing scope. Omit URL schemes and ports outside 1–65535.", 422)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	send(w, 200, []registry.Connection{c})
}
