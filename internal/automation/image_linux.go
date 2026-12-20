package automation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/provenance/blobproof"
)

type imageStage struct {
	Lock       string            `json:"lock_sha256,omitempty"`
	Recipe     string            `json:"recipe_sha256"`
	Log        string            `json:"log_sha256"`
	Manifest   string            `json:"manifest"`
	ImageID    string            `json:"image_id"`
	Base       string            `json:"base"`
	SBOMs      map[string]string `json:"sboms"`
	Config     map[string]string `json:"config"`
	Packages   int               `json:"package_count"`
	Bytes      int64             `json:"bytes"`
	Build      float64           `json:"build_s"`
	Export     float64           `json:"export_s"`
	Generation float64           `json:"sbom_s"`
}
type imageProbe struct {
	Bundle    string   `json:"bundle_sha256,omitempty"`
	Utils     string   `json:"requests_utils_sha256,omitempty"`
	Withdrawn []string `json:"withdrawn_roots,omitzero"`

	Installed     map[string]string `json:"installed_python,omitempty"`
	Client        *bool             `json:"python_client,omitempty"`
	Release       string            `json:"release"`
	Prediction    string            `json:"prediction"`
	Authorization string            `json:"authorization"`
	Storage       string            `json:"storage"`
	UID           int               `json:"uid"`
	Transactions  int               `json:"transactions"`
	Ready         int               `json:"ready_us"`
	Latency       int               `json:"latency_us"`
	Rate          float64           `json:"requests_s"`
	Wall          float64           `json:"wall_ms"`
	Passed        bool              `json:"passed"`
}
type imageReceipt struct {
	Family     string                `json:"family"`
	Platform   string                `json:"platform"`
	Tenant     string                `json:"tenant"`
	Trial      string                `json:"trial"`
	Owner      string                `json:"owner"`
	Job        string                `json:"job"`
	Plan       string                `json:"plan"`
	Action     string                `json:"action"`
	State      string                `json:"state"`
	Security   string                `json:"security"`
	Previous   string                `json:"previous"`
	At         float64               `json:"at"`
	Elapsed    float64               `json:"elapsed_s"`
	Original   imageStage            `json:"original"`
	Candidate  imageStage            `json:"candidate"`
	Tests      map[string]imageProbe `json:"tests"`
	Changes    map[string][]string   `json:"changes"`
	Production *bool                 `json:"production_authorized"`
}
type ImageReview struct {
	RepairDigest      string            `json:"repair_sha256,omitempty"`
	MatchedRepair     bool              `json:"expected_repair_matched,omitempty"`
	Targets           map[string]string `json:"advisory_targets,omitempty"`
	Comparisons       []inventoryCheck  `json:"inventory_comparisons,omitempty"`
	VerifiedImages    bool              `json:"image_layers_verified"`
	ReplayedInventory bool              `json:"inventory_replayed"`
	Qualified         bool              `json:"independently_qualified"`
	Signed            bool              `json:"signed"`
	Approved          bool              `json:"approved_for_evaluation_only"`
	RecordDigest      string            `json:"record_sha256"`
	AssessmentDigest  string            `json:"assessment_sha256,omitempty"`
	Assessed          time.Time         `json:"assessed_at,omitzero"`
	ValidUntil        time.Time         `json:"valid_until,omitzero"`
	Findings          []conclusion      `json:"findings,omitempty"`
	Record            imageReceipt      `json:"record"`
	Application       bool              `json:"application"`
	Recovery          bool              `json:"recovery"`
	PermitExpired     bool              `json:"permit_expired"`
	Holds             []string          `json:"holds"`
}
type imageJob struct {
	Targets     map[string]string   `json:"targets,omitempty"`
	Family      string              `json:"family"`
	Platform    string              `json:"platform"`
	Base        string              `json:"base"`
	Replacement string              `json:"replacement"`
	Action      string              `json:"action"`
	Release     string              `json:"release"`
	Profile     string              `json:"profile"`
	Recipe      string              `json:"recipe"`
	Negative    bool                `json:"negative"`
	Inputs      map[string]string   `json:"inputs"`
	Delta       map[string][]string `json:"delta"`
}
type imagePlan struct {
	RecoveryReview   bool              `json:"recovery_review,omitempty"`
	RuntimeInventory bool              `json:"runtime_inventory,omitempty"`
	Link             string            `json:"link,omitempty"`
	Original         string            `json:"original,omitempty"`
	Workload         string            `json:"workload,omitempty"`
	Console          string            `json:"console,omitempty"`
	Schema           string            `json:"schema"`
	Tenant           string            `json:"tenant"`
	Nonce            string            `json:"nonce"`
	Owner            string            `json:"owner"`
	Archive          map[string]string `json:"archive"`
	Issued           int64             `json:"issued"`
	Expires          int64             `json:"expires"`
	Workers          int               `json:"workers"`
	Jobs             []jsontext.Value  `json:"jobs"`
	Thresholds       map[string]int    `json:"thresholds"`
}

func imageDecode(b []byte, out any) bool {
	return json.Unmarshal(b, out, json.RejectUnknownMembers(true)) == nil
}

func (p imageProbe) passes(l map[string]int) bool {
	return (p.Client == nil || *p.Client) && p.Release == "1.0" && p.Prediction == "high" && p.UID == 65532 && p.Transactions == 20 && p.Authorization == "401/403" && p.Storage == "ephemeral" && p.Ready > 0 && p.Ready <= l["ready_us"] && p.Latency >= 0 && p.Latency <= l["latency_us"] && p.Rate >= float64(l["min_requests_s"]) && p.Wall > 0 && p.Wall <= float64(l["wall_ms"])
}

func (d packet) checkImage(stage string, s imageStage, key []byte, pin string, job imageJob, images *os.Root) trialInventory {
	if !strings.HasPrefix(s.Manifest, "sha256:") || !hash.MatchString(s.ImageID) || s.Packages < 1 || s.Bytes < 1 || len(s.SBOMs) != 3 || len(s.Config) != 11 {
		return nil
	}
	for _, field := range []string{"Entrypoint", "Cmd", "Env", "User", "Labels", "WorkingDir", "Healthcheck", "ExposedPorts", "Volumes", "StopSignal", "Shell"} {
		if !hash.MatchString(s.Config[field]) {
			return nil
		}
	}
	if d.bound(stage+".Containerfile", 65536, s.Recipe) == nil || d.bound(stage+".build.log", 2<<20, s.Log) == nil {
		return nil
	}
	m := d.bound(stage+".manifest.json", 65536, strings.TrimPrefix(s.Manifest, "sha256:"))
	var manifest trialManifest
	if json.Unmarshal(m, &manifest) != nil || !manifest.matches(s) {
		return nil
	}
	var inventory trialInventory
	if stage == "original" {
		if _, err := blobproof.VerifyPrivate(m, key, d.get("original.bundle", 4096), nil, nil, pin); err != nil {
			return nil
		}
	}
	for _, fmt := range []string{"syft-json", "spdx-json", "cyclonedx-json"} {
		raw := d.bound(stage+"."+fmt, 32<<20, s.SBOMs[fmt])
		if raw == nil {
			return nil
		}
		if fmt == "syft-json" {
			var doc trialSyft
			if json.Unmarshal(raw, &doc) != nil {
				return nil
			}
			var c *trialConfig
			inventory, c = doc.inventory(s, job.Family, m, manifest)
			probe := job.Inputs["probe"]
			if inventory == nil || !doc.application(probe, c.RootFS.IDs[len(c.RootFS.IDs)-1]) {
				return nil
			}
			app := applicationLayer{pin: probe, profile: "v1"}
			if job.Negative && stage == "candidate" {
				app.profile = "broken"
			}
			if images != nil && verifyTrialLayout(images, stage, s, m, manifest, c, app) != nil {
				return nil
			}
		}
		if fmt == "cyclonedx-json" {
			if _, err := blobproof.VerifyImageSBOM(m, key, d.get(stage+".att", 4<<20), raw, pin); err != nil {
				return nil
			}
		}
	}
	return inventory
}

func (d packet) history(raw []byte, quarantine bool) bool {
	lines := bytes.Split(bytes.TrimSuffix(d.get("history.jsonl", 128<<10), []byte("\n")), []byte("\n"))
	expected := []string{"build queued", "building", "candidate constructed", "validation in progress", "validation pending"}
	if quarantine {
		expected = append(expected[:4], "validation failed", "quarantined")
	}
	if len(lines) != len(expected) || !bytes.Equal(lines[len(lines)-1], raw) {
		return false
	}
	prev := ""
	for i, b := range lines {
		var step struct {
			State      string `json:"state"`
			Previous   string `json:"previous"`
			Production *bool  `json:"production_authorized"`
		}
		if json.Unmarshal(b, &step) != nil || step.State != expected[i] || step.Previous != prev || step.Production == nil || *step.Production {
			return false
		}
		prev = digest(b)
	}
	return true
}

// ReviewImage replays a lab record. Expired permits allow historical review only.
// No authentication path here creates a release signature or approval.
func ReviewImage(dir, layouts, tenant, authority, recorder, assessor, release, approver string, now time.Time) (result ImageReview, err error) {
	root, err := fileguard.LocalRoot(dir, true)
	if err != nil {
		return result, badTrial
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	d := packet{root}
	raw := d.get("record.json", 64<<10)
	key := d.get("recorder.pub", 4096)
	var r imageReceipt
	if _, e := blobproof.VerifyPrivate(raw, key, d.get("record.bundle", 4096), nil, nil, recorder); e != nil || !imageDecode(raw, &r) || r.Production == nil || *r.Production || r.Tenant != tenant || !ident.MatchString(tenant) || r.Security != "unverified" || !d.history(raw, r.State == "quarantined") {
		return result, badTrial
	}
	plan := d.bound("plan.json", 16384, r.Plan)
	pub := d.bound("authority.pem", 4096, authority)
	block, rest := pem.Decode(pub)
	if block == nil || len(rest) != 0 || block.Type != "PUBLIC KEY" || !bytes.Equal(pem.EncodeToMemory(block), pub) {
		return result, badTrial
	}
	parsed, e := x509.ParsePKIXPublicKey(block.Bytes)
	signer, ok := parsed.(ed25519.PublicKey)
	var p imagePlan
	if e != nil || !ok || !ed25519.Verify(signer, plan, d.get("plan.sig", 64)) || !imageDecode(plan, &p) || p.Schema != "krino.image-lab/v1" || p.Tenant != tenant || p.Owner != r.Owner || p.Nonce != r.Trial || !hash.MatchString(p.Nonce) || p.Issued <= 0 || p.Expires-p.Issued > 3600 || r.At < float64(p.Issued) || r.At >= float64(p.Expires) || r.At >= float64(now.Unix()+1) {
		return result, badTrial
	}
	var j imageJob
	count := 0
	for _, item := range p.Jobs {
		if digest(item) == r.Job {
			count++
			if !imageDecode(item, &j) {
				return result, badTrial
			}
		}
	}
	if count != 1 || r.Platform != "linux/amd64" || j.Platform != r.Platform || j.Family != r.Family || j.Action != r.Action || j.Profile != "cpu-classifier/v1" || j.Release != "1.0" || r.Original.Base != j.Base || r.Candidate.Base != j.Replacement || r.Original.Manifest == r.Candidate.Manifest || len(j.Delta) == 0 || len(j.Delta) > 256 || !maps.EqualFunc(j.Delta, r.Changes, slices.Equal[[]string]) || !maps.Equal(r.Original.Config, r.Candidate.Config) {
		return result, badTrial
	}
	for _, pair := range j.Delta {
		if len(pair) != 2 || pair[0] == "" || pair[1] == "" || pair[0] == pair[1] {
			return result, badTrial
		}
	}
	var images *os.Root
	if layouts != "" {
		images, err = fileguard.LocalRoot(layouts, true)
		if err != nil {
			return result, badTrial
		}
		defer func() { err = errors.Join(err, images.Close()) }()
	}
	before := d.checkImage("original", r.Original, key, recorder, j, images)
	after := d.checkImage("candidate", r.Candidate, key, recorder, j, images)
	repair, valid := d.pythonEvidence(j, r, before, after, p.RuntimeInventory)
	if !approvedDelta(before, after, j.Delta) || !valid {
		return result, badTrial
	}
	for _, k := range []string{"ready_us", "latency_us", "min_requests_s", "wall_ms"} {
		if p.Thresholds[k] <= 0 || p.Thresholds[k] > 10000000 {
			return result, badTrial
		}
	}
	if len(r.Tests) != 4 {
		return result, badTrial
	}
	for _, name := range []string{"original", "candidate", "restart", "recovery"} {
		v, exists := r.Tests[name]
		if !exists || v.passes(p.Thresholds) != v.Passed {
			return result, badTrial
		}
	}
	passed := r.Tests["original"].Passed && r.Tests["candidate"].Passed && r.Tests["restart"].Passed
	restored := r.Tests["recovery"].Passed
	if (r.State == "validation pending") != (passed && restored && !j.Negative) {
		return result, badTrial
	}
	result = ImageReview{VerifiedImages: images != nil, ReplayedInventory: true, RecordDigest: digest(raw), Record: r, Application: passed, Recovery: restored, PermitExpired: now.Unix() >= p.Expires, Holds: []string{"Independent vulnerability comparison and control review required.", "Release signature and human approval absent."}}
	if result.PermitExpired {
		result.Holds = append(result.Holds, "Build authorization expired. Historical observations only.")
	}
	if r.State == "quarantined" {
		result.Holds = append(result.Holds, "Quarantined. Do not promote.")
	}
	if assessor != "" {
		if assessor == recorder || d.checkAssessment(&result, raw, assessor, digest(block.Bytes), p.Thresholds, j.Targets, now, [2]trialInventory{before, after}) != nil {
			return ImageReview{}, badTrial
		}
		if deadline := time.Unix(p.Expires, 0); deadline.Before(result.ValidUntil) {
			result.ValidUntil = deadline
		}
	}
	if j.Action == pythonAction {
		if p.RecoveryReview && (p.Console == "" || !p.RuntimeInventory) {
			return ImageReview{}, denied
		}
		if p.Console != "" && p.Tenant == "local" && (p.Original != r.Original.Manifest || !hash.MatchString(p.Workload) || p.Link == "") {
			return ImageReview{}, badTrial
		}
		if p.Console != "" && (p.Console == authority || !d.approvedBuild(p, buildOffer{r.Job, r.Original.Manifest, r.Plan}, int64(r.At))) {
			return ImageReview{}, badTrial
		}
		result.Targets = j.Targets
		result.RepairDigest = repair
	}
	if j.Action == pythonAction && assessor == "" {
		result.Holds = append(result.Holds, "Independent decisions for both dependency repairs are required.")
	}
	if images == nil {
		result.Holds = append(result.Holds, "Original and candidate OCI layers have not been verified.")
	}
	if d.decision(&result, recorder, assessor, release, approver, now) != nil {
		return ImageReview{}, badTrial
	}
	return result, nil
}
