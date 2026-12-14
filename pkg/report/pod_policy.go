package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"
)

// PodPolicy authorizes dynamic inventory from exactly one operator and Scan or ScanSchedule
// generation. It cannot authorize a successful vulnerability or runtime run.
type PodPolicy struct {
	Schema      string    `json:"schema"`
	Producer    string    `json:"producer_key_sha256"`
	Cluster     string    `json:"cluster"`
	Namespace   string    `json:"namespace"`
	UID         string    `json:"scan_uid,omitempty"`
	ScheduleUID string    `json:"schedule_uid,omitempty"`
	Generation  int64     `json:"generation"`
	App         string    `json:"application"`
	From        time.Time `json:"valid_from"`
	Expires     time.Time `json:"expires_at"`
	Sensor      string    `json:"falco_key_sha256,omitempty"`
	MaxAge      int64     `json:"max_age_seconds"`
}

type PodRecord struct {
	UID        string   `json:"uid"`
	Containers int      `json:"containers"`
	HostAccess bool     `json:"host_access"`
	Images     []string `json:"image_digests"`
	Unresolved int      `json:"unresolved"`
}

var badPod = errors.New("invalid or expired operator inventory or scope")

func IsPodPolicy(data []byte) bool {
	var h struct {
		Schema string `json:"schema"`
	}
	return len(data) <= 8192 && json.Unmarshal(data, &h) == nil && h.Schema == "krino.pod-policy/v1"
}

func ParsePodPolicy(data []byte, now time.Time) (PodPolicy, error) {
	var p PodPolicy
	if !IsPodPolicy(data) || json.Unmarshal(data, &p, json.RejectUnknownMembers(true)) != nil ||
		p.Sensor != "" && (!sourceHash.MatchString(p.Sensor) || p.Sensor == p.Producer) ||
		!sourceHash.MatchString(p.Producer) || !engineName.MatchString(p.Cluster) || !engineName.MatchString(p.Namespace) ||
		(p.UID == "") == (p.ScheduleUID == "") || !engineName.MatchString(p.UID+p.ScheduleUID) || p.Generation <= 0 || !label(p.App) || p.From.IsZero() || now.Before(p.From) ||
		!now.Before(p.Expires) || p.MaxAge < 1 || p.MaxAge > 86400 {
		return PodPolicy{}, badPod
	}
	return p, nil
}

// PodSnapshot projects only inventory. Stable asset identifiers span Scan
// generations while the collection digest binds the specific authorized policy.
func PodSnapshot(data []byte, at time.Time, records []PodRecord) ([]byte, error) {
	return podSnapshot(data, at, records, nil)
}
func podSnapshot(data []byte, at time.Time, records []PodRecord, proof *falcoProof) ([]byte, error) {
	policy, err := ParsePodPolicy(data, at)
	if err != nil || len(records) == 0 || len(records) > 1000 {
		return nil, badPod
	}
	var alerts map[string]falcoCount
	if policy.Sensor != "" || proof != nil {
		if _, err := proof.verify(data, policy, at); err != nil {
			return nil, badPod
		}
		alerts = proof.Batch.Pods
	}
	matched := 0
	records = slices.Clone(records)
	slices.SortFunc(records, func(a, b PodRecord) int { return bytes.Compare([]byte(a.UID), []byte(b.UID)) })
	encoded, err := json.Marshal(records)
	if err != nil {
		return nil, badPod
	}
	pin := fmt.Sprintf("%x", sha256.Sum256(append(append(bytes.Clone(data), 0), encoded...)))
	doc := snapshot{Falco: proof, Schema: "krino.snapshot/v1", Captured: at.UTC()}
	for index, r := range records {
		if !engineName.MatchString(r.UID) || index > 0 && records[index-1].UID == r.UID || r.Containers < 1 || r.Containers > 1024 ||
			r.Unresolved < 0 || r.Unresolved > r.Containers || len(r.Images) > r.Containers-r.Unresolved ||
			r.Unresolved < r.Containers && len(r.Images) == 0 {
			return nil, badPod
		}
		for i, img := range r.Images {
			if !sourceHash.MatchString(img) || i > 0 && r.Images[i-1] >= img {
				return nil, badPod
			}
		}
		inv := &PodInventory{UID: r.UID, Containers: r.Containers, ImageDigests: r.Images, Unresolved: r.Unresolved}
		if n, ok := alerts[r.UID]; ok {
			inv.Alerts = &n.Total
			inv.Urgent = n.Urgent
			matched++
		}
		cluster := &ClusterEvidence{Cluster: policy.Cluster, Namespace: policy.Namespace, HostAccess: &r.HostAccess, Inventory: inv}
		w := workload{ID: policy.Cluster + "/" + policy.Namespace + "/" + r.UID, Kind: "kubernetes", App: policy.App,
			Posture: &Posture{Collection: pin, Cluster: cluster}, Expected: []string{"krino", "trivy", "grype", "clair"}}
		for _, engine := range w.Expected {
			w.Runs = append(w.Runs, run{Engine: engine, Status: "unavailable"})
		}
		doc.Assets = append(doc.Assets, w)
	}
	if matched != len(alerts) {
		return nil, badPod
	}
	return encodeEnriched(&doc)
}

// VerifyPodSnapshot authenticates the bytes before parsing and rebuilds the
// permitted projection. Even a valid operator key cannot add scanner claims.
func VerifyPodSnapshot(raw, sig, key, policy []byte, now time.Time) (*Portfolio, error) {
	c, err := ParsePodPolicy(policy, now)
	if err != nil {
		return nil, err
	}
	_, fp, err := authenticate(bytes.NewReader(raw), bytes.NewReader(sig), bytes.NewReader(key), 4<<20)
	if err != nil || fp != c.Producer {
		return nil, badPod
	}
	s, sha, err := decodeSnapshot(raw, false)
	if err != nil || s.Captured.After(now) || s.Captured.Before(c.From) {
		return nil, badPod
	}
	until := s.Captured.Add(time.Duration(c.MaxAge) * time.Second)
	if c.Expires.Before(until) {
		until = c.Expires
	}
	if s.Falco != nil {
		deadline, err := s.Falco.verify(policy, c, s.Captured)
		if err != nil {
			return nil, badPod
		}
		if deadline.Before(until) {
			until = deadline
		}
	}
	if !now.Before(until) {
		return nil, badPod
	}
	var records []PodRecord
	for _, asset := range s.Assets {
		p := asset.Posture
		if p == nil || p.Cluster == nil || p.Cluster.Inventory == nil || p.Cluster.HostAccess == nil {
			return nil, badPod
		}
		i := p.Cluster.Inventory
		records = append(records, PodRecord{UID: i.UID, Containers: i.Containers, HostAccess: *p.Cluster.HostAccess, Images: i.ImageDigests, Unresolved: i.Unresolved})
	}
	canonical, err := podSnapshot(policy, s.Captured, records, s.Falco)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, badPod
	}
	p, err := buildPortfolio(s, sha, "")
	if err != nil || p.Totals.Gaps != 4*len(records) {
		return nil, badPod
	}
	p.Authentication = &Authentication{KeyDigest: fp, PolicyDigest: fmt.Sprintf("%x", sha256.Sum256(policy)), Checked: now.UTC(), ValidUntil: until.UTC(), Gaps: p.Totals.Gaps}
	return p, nil
}
