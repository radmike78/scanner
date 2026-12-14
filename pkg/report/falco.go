package report

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json/v2"
	"fmt"
	"time"
)

// The raw Falco stream stays at the isolated collector. Only aggregate
// counts, time bounds and its digest cross the sensor trust boundary.
type falcoCount struct {
	Total  int `json:"total"`
	Urgent int `json:"urgent"`
}
type falcoBatch struct {
	Schema string                `json:"schema"`
	Policy string                `json:"policy_sha256"`
	Source string                `json:"source_sha256"`
	Oldest time.Time             `json:"oldest"`
	End    time.Time             `json:"exported"`
	Pods   map[string]falcoCount `json:"pods"`
}
type falcoProof struct {
	Batch     falcoBatch `json:"batch"`
	Public    []byte     `json:"public"`
	Signature []byte     `json:"signature"`
}

func digestFalco(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }

// SignFalco summarizes one bounded, namespace-filtered Falco JSONL export.
// A blank batch is never evidence of sensor health or complete coverage.
func SignFalco(policy, raw []byte, key ed25519.PrivateKey, now time.Time) ([]byte, error) {
	p, err := ParsePodPolicy(policy, now)
	if err != nil || p.Sensor == "" || len(key) != ed25519.PrivateKeySize || len(raw) == 0 || len(raw) > 4<<20 {
		return nil, badPod
	}
	b := falcoBatch{Schema: "krino.falco/v1", Policy: digestFalco(policy), Source: digestFalco(raw), Oldest: now.UTC(), End: now.UTC(), Pods: map[string]falcoCount{}}
	type event struct {
		pod, rule string
		when      time.Time
	}
	seen := map[event]bool{}
	for line := range bytes.Lines(raw) {
		var a alert
		if len(line) > 65536 || len(seen) >= 4096 || checkComplexity(line) != nil || json.Unmarshal(line, &a) != nil ||
			!label(a.Rule) || !engineName.MatchString(a.Fields.UID) || a.Time.IsZero() || a.Time.After(now) ||
			a.Fields.Cluster != p.Cluster || a.Fields.Namespace != p.Namespace {
			return nil, badPod
		}
		k := event{a.Fields.UID, a.Rule, a.Time.UTC()}
		if seen[k] {
			return nil, badPod
		}
		seen[k] = true
		if k.when.Before(b.Oldest) {
			b.Oldest = k.when
		}
		n := b.Pods[k.pod]
		n.Total++
		switch a.Priority {
		case "Emergency", "Alert", "Critical":
			n.Urgent++
		case "Error", "Warning", "Notice", "Informational", "Debug":
		default:
			return nil, badPod
		}
		b.Pods[k.pod] = n
	}
	data, err := json.Marshal(b, json.Deterministic(true))
	if err != nil {
		return nil, badPod
	}
	proof := falcoProof{Batch: b, Public: key.Public().(ed25519.PublicKey), Signature: ed25519.Sign(key, data)}
	if _, err := proof.verify(policy, p, now); err != nil {
		return nil, err
	}
	return json.Marshal(proof, json.Deterministic(true))
}

func (f *falcoProof) verify(policy []byte, p PodPolicy, at time.Time) (time.Time, error) {
	if f == nil || len(f.Public) != ed25519.PublicKeySize {
		return time.Time{}, badPod
	}
	pub := ed25519.PublicKey(f.Public)
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil || digestFalco(der) != p.Sensor {
		return time.Time{}, badPod
	}
	b := &f.Batch
	deadline := b.Oldest.Add(time.Duration(p.MaxAge) * time.Second)
	if b.Schema != "krino.falco/v1" || b.Policy != digestFalco(policy) || !sourceHash.MatchString(b.Source) ||
		b.Oldest.Before(p.From) || b.End.Before(b.Oldest) || b.End.After(at) || !at.Before(deadline) || len(b.Pods) == 0 || len(b.Pods) > 1000 {
		return time.Time{}, badPod
	}
	total := 0
	for uid, n := range b.Pods {
		if !engineName.MatchString(uid) || n.Total < 1 || n.Total > 4096-total || n.Urgent < 0 || n.Urgent > n.Total {
			return time.Time{}, badPod
		}
		total += n.Total
	}
	data, err := json.Marshal(b, json.Deterministic(true))
	if err != nil || !ed25519.Verify(pub, data, f.Signature) {
		return time.Time{}, badPod
	}
	return deadline, nil
}

// PodSnapshotWithFalco verifies the independent signature before projection.
func PodSnapshotWithFalco(policy []byte, at time.Time, records []PodRecord, input []byte) ([]byte, error) {
	var proof falcoProof
	if len(input) > 256<<10 || checkComplexity(input) != nil || json.Unmarshal(input, &proof, json.RejectUnknownMembers(true)) != nil {
		return nil, badPod
	}
	return podSnapshot(policy, at, records, &proof)
}
