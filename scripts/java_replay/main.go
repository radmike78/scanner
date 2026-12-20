// java_replay regenerates signed-off Maven review inputs for the offline solver.
// Build from a trusted checkout, never a submitted project or its package cache.
package main

import (
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"github.com/radmike78/scanner/pkg/plan"
	"io"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"
)

type review struct {
	Kind     string               `json:"kind"`
	Tool     string               `json:"tool"`
	Inputs   map[string]string    `json:"inputs"`
	Maven    []string             `json:"maven_requests"`
	Modules  map[string][2]string `json:"maven_modules"`
	Files    []plan.ChangeSet     `json:"files"`
	Targets  map[string][2]string `json:"targets"`
	Holds    []string             `json:"holds"`
	Expires  time.Time            `json:"expires"`
	Research string               `json:"research"`
	Matches  []struct {
		Conflicts []any `json:"conflicts"`
	} `json:"matches"`
}

type job struct {
	Review   review               `json:"review"`
	Files    map[string][]byte    `json:"files"`
	Approved map[string][2]string `json:"approved"`
}

type replay struct {
	Candidate map[string][]byte    `json:"candidate"`
	Requests  map[string][2]string `json:"requests"`
	Targets   map[string][2]string `json:"targets"`
	Approved  map[string][2]string `json:"approved"`
	Expires   time.Time            `json:"expires"`
}

var hold = errors.New("Maven project held. Verify approval, source identity, research and support for the graph.")

func prepare(data []byte, digest string, now time.Time) (*replay, error) {
	var j job
	if len(data) > 4<<20 || fmt.Sprintf("%x", sha256.Sum256(data)) != digest || json.Unmarshal(data, &j) != nil {
		return nil, hold
	}
	r := j.Review
	if r.Kind != "maven" || r.Tool != "Maven" || len(r.Holds) != 0 || len(r.Research) != 64 || strings.Trim(r.Research, "0123456789abcdef") != "" || !now.Before(r.Expires) || len(j.Approved) == 0 || len(j.Approved) > 512 {
		return nil, hold
	}
	for _, match := range r.Matches {
		if len(match.Conflicts) > 0 {
			return nil, hold
		}
	}
	p, files, err := plan.CoordinateJava(j.Files, r.Targets)
	if err != nil || p.Tool != r.Tool || len(p.Inputs) != len(r.Inputs) || !reflect.DeepEqual(p.Files, r.Files) || !maps.Equal(p.MavenModules, r.Modules) {
		return nil, hold
	}
	for _, src := range p.Inputs {
		if r.Inputs[src.Name] != src.SHA256 {
			return nil, hold
		}
	}
	requests := p.MavenModules
	if p.ResolverReady {
		a, e1 := p.MavenRequest(false)
		b, e2 := p.MavenRequest(true)
		if e1 != nil || e2 != nil || !slices.Equal(r.Maven, []string{string(a), string(b)}) {
			return nil, hold
		}
		requests = map[string][2]string{"pom.xml": {string(a), string(b)}}
	} else if len(requests) == 0 || len(r.Maven) != 0 {
		return nil, hold
	}
	return &replay{files, requests, r.Targets, j.Approved, r.Expires}, nil
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, hold)
		os.Exit(1)
	}
	b, e := io.ReadAll(io.LimitReader(os.Stdin, (4<<20)+1))
	result, err := prepare(b, os.Args[1], time.Now().UTC())
	if err != nil || e != nil {
		fmt.Fprintln(os.Stderr, hold)
		os.Exit(1)
	}
	if json.MarshalWrite(os.Stdout, result) != nil {
		os.Exit(1)
	}
}
