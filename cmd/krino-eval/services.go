package main

import (
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"time"
)

// Only the local operator can publish a snapshot via container exec. This
// process cannot initiate connections or accept destinations from the browser.
const serviceFile = "/run/evaluation/session/services.json"
const pendingFile = serviceFile + ".pending"

var instanceName = regexp.MustCompile("^[a-z][a-z0-9-]{0,31}$")

type serviceCheck struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	State string `json:"state"`
}

type serviceSummary struct {
	Checked  time.Time      `json:"checked"`
	Services []serviceCheck `json:"services"`
}

func encodeServices(input io.Reader, now time.Time) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(input, 4097))
	var rows []serviceCheck
	bad := errors.New("invalid service check")
	if err != nil || len(data) > 4096 || json.Unmarshal(data, &rows, json.RejectUnknownMembers(true)) != nil || len(rows) == 0 || len(rows) > 13 {
		return nil, bad
	}
	seen := map[string]bool{}
	for i, r := range rows {
		if !instanceName.MatchString(r.Name) || seen[r.Name] || (i == 0) != (r.Name == "local") || (i == 0) != (r.Kind == "local") {
			return nil, bad
		}
		seen[r.Name] = true
		switch r.Kind {
		case "local", "clair", "clair-health", "quay":
		default:
			return nil, bad
		}
		switch r.State {
		case "ready", "unavailable", "invalid", "denied", "tls-error", "stopped":
		default:
			return nil, bad
		}
	}
	return json.Marshal(serviceSummary{now.UTC(), rows})
}

func publishServices(input io.Reader) error {
	data, err := encodeServices(input, time.Now())
	if err != nil {
		return err
	}
	if err = os.WriteFile(pendingFile, data, 0600); err != nil {
		return err
	}
	return os.Rename(pendingFile, serviceFile)
}

func readServices(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "Read only", 405)
		return
	}
	data, err := os.ReadFile(serviceFile)
	if errors.Is(err, os.ErrNotExist) {
		data = []byte(`{"services":[]}`)
	} else if err != nil {
		http.Error(w, "Service checks unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if _, err = w.Write(data); err != nil {
		return
	}
}
