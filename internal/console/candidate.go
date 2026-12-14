package console

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

// TestOrder is inert. A testing approval never authorizes a rollout.
type TestOrder struct {
	members    map[string]principal
	Schema     string     `json:"schema"`
	Tenant     string     `json:"tenant"`
	Checkpoint Checkpoint `json:"checkpoint"`
	Snapshot   string     `json:"snapshot_sha256"`
	Subject    string     `json:"subject"`
	Index      int        `json:"index"`
	App        string     `json:"application"`
	Baseline   string     `json:"baseline"`
	Candidate  string     `json:"candidate"`
	Approved   time.Time  `json:"approved_at"`
	Expires    time.Time  `json:"expires_at"`
}

func manifest(id string) bool {
	d, ok := strings.CutPrefix(id, "sha256:")
	return ok && keyPattern.MatchString(d) && d != strings.Repeat("0", 64)
}

// Require an externally retained checkpoint for the exact current log,
// including any reassignment, revocation or reopening since approval.
func DatabaseTestOrder(path string, backend ReviewBackend, index int, candidate string) (TestOrder, error) {
	c, err := readConfig(path)
	if err != nil {
		return TestOrder{}, err
	}
	srv, err := configureBackend(c, backend)
	if err != nil {
		return TestOrder{}, err
	}
	s := srv.Handler.(*service)
	t := c.Tenants[0]
	if t.Checkpoint == nil || len(t.Members) == 0 {
		return TestOrder{}, errConfig
	}
	ws := s.users[t.Members[0].Key].ws
	approval := ws.last[index]
	if approval.Action != "approve" || len(ws.events) != t.Checkpoint.Events || !manifest(candidate) {
		return TestOrder{}, errTransition
	}
	now := time.Now().UTC()
	expires := approval.At.Add(24 * time.Hour)
	if approval.At.After(now) || !now.Before(expires) {
		return TestOrder{}, errTransition
	}
	finding := ws.portfolio.Findings[index]
	if finding.Kind != "container" || !manifest(finding.Asset) || finding.Asset == candidate {
		return TestOrder{}, errTransition
	}
	for i := len(ws.events) - 1; i >= 0; i-- {
		e := ws.events[i]
		if e.Index != index {
			continue
		}
		actor := s.users[e.Key]
		if actor.ws != ws || actor.ID != e.Actor || actor.Role != roleFor(e) {
			return TestOrder{}, errTransition
		}
		if actor.Retire != "" && e.Key == actor.Key {
			until, err := time.Parse(time.RFC3339, actor.Retire)
			if err != nil || !now.Before(until) {
				return TestOrder{}, errTransition
			}
		}
		if e.Action == "request" {
			break
		}
		if e.Action != "approve" {
			return TestOrder{}, errTransition
		}
	}
	return TestOrder{s.users, "krino.test-order/v1", ws.id, *t.Checkpoint, ws.portfolio.Digest, approval.Subject, index, finding.App, finding.Asset, candidate, approval.At, expires}, nil
}

// TestFiles come from a protected administration host. Public keys and
// coverage requirements must be provisioned independently of the receipts.
type TestFiles struct {
	TestLog, RollbackLog                          string
	Runner, Receipt, Signature                    string
	Assessor, Snapshot, SnapshotSignature, Policy string
}

type testReceipt struct {
	Schema      string    `json:"schema"`
	Order       string    `json:"order_sha256"`
	Snapshot    string    `json:"snapshot_sha256"`
	Started     time.Time `json:"started_at"`
	Finished    time.Time `json:"finished_at"`
	TestLog     string    `json:"test_log_sha256"`
	TestsPassed bool      `json:"tests_passed"`
	Restored    string    `json:"restored_manifest"`
	RollbackLog string    `json:"rollback_log_sha256"`
}

func (o TestOrder) Bytes() ([]byte, error) {
	data, err := json.Marshal(o)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// VerifyCandidate tests an independent signed snapshot and a runner receipt.
// A successful check covers only a lab candidate with no reported findings.
// It neither changes a ledger nor infers that a production fix took effect.
func VerifyCandidate(order TestOrder, paths TestFiles) ([]byte, error) {
	raw, err := privateFile(paths.Receipt, 8192)
	if err != nil {
		return nil, errStore
	}
	sig, err := privateFile(paths.Signature, ed25519.SignatureSize)
	if err != nil {
		return nil, errStore
	}
	key, err := privateFile(paths.Runner, 4096)
	if err != nil {
		return nil, errStore
	}
	block, rest := pem.Decode(key)
	if block == nil || len(rest) != 0 || block.Type != "PUBLIC KEY" || !bytes.Equal(pem.EncodeToMemory(block), key) {
		return nil, errConfig
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	pub, ok := parsed.(ed25519.PublicKey)
	if err != nil || !ok || !ed25519.Verify(pub, raw, sig) {
		return nil, errStore
	}
	snapshot, err := privateFile(paths.Snapshot, 4<<20)
	if err != nil {
		return nil, errStore
	}
	signature, err := privateFile(paths.SnapshotSignature, ed25519.SignatureSize)
	if err != nil {
		return nil, errStore
	}
	assessor, err := privateFile(paths.Assessor, 4096)
	if err != nil {
		return nil, errStore
	}
	policy, err := privateFile(paths.Policy, 4<<20)
	if err != nil {
		return nil, errStore
	}
	now := time.Now().UTC()
	p, err := report.ReadVerifiedPortfolio(bytes.NewReader(snapshot), bytes.NewReader(signature), bytes.NewReader(assessor), bytes.NewReader(policy), "", now)
	if err != nil || order.members[p.Authentication.KeyDigest].ws != nil || order.members[hashHex(block.Bytes)].ws != nil || p.Authentication.KeyDigest == hashHex(block.Bytes) || p.Authentication.Gaps != 0 || len(p.Findings) != 0 || len(p.Coverage) != 4 || p.Totals.Assets != 1 {
		return nil, errTransition
	}
	seen := map[string]bool{}
	required := map[string]bool{"krino": true, "trivy": true, "grype": true, "clair": true}
	for _, r := range p.Coverage {
		if seen[r.SourceHash] || r.Asset != order.Candidate || r.App != order.App || r.Kind != "container" || !required[r.Engine] || r.Status != "complete" || !keyPattern.MatchString(r.SourceHash) || r.SourceHash == strings.Repeat("0", 64) {
			return nil, errTransition
		}
		seen[r.SourceHash] = true
		delete(required, r.Engine)
	}
	var receipt testReceipt
	data, err := order.Bytes()
	if err != nil || json.Unmarshal(raw, &receipt, json.RejectUnknownMembers(true)) != nil ||
		receipt.Schema != "krino.test-receipt/v1" || receipt.Order != hashHex(data) || receipt.Snapshot != p.Digest ||
		!receipt.TestsPassed || receipt.Restored != order.Baseline || receipt.Started.Before(order.Approved) ||
		p.Captured.Before(receipt.Started) || !receipt.Finished.After(p.Captured) || receipt.Finished.After(now) || !now.Before(order.Expires) ||
		!manifest("sha256:"+receipt.TestLog) || !manifest("sha256:"+receipt.RollbackLog) || receipt.TestLog == receipt.RollbackLog {
		return nil, errTransition
	}
	tests, err := privateFile(paths.TestLog, 4<<20)
	if err != nil || len(tests) == 0 || hashHex(tests) != receipt.TestLog {
		return nil, errStore
	}
	rollback, err := privateFile(paths.RollbackLog, 4<<20)
	if err != nil || len(rollback) == 0 || hashHex(rollback) != receipt.RollbackLog {
		return nil, errStore
	}
	return json.Marshal(struct {
		Schema   string    `json:"schema"`
		Order    TestOrder `json:"order"`
		Receipt  string    `json:"receipt_sha256"`
		Runner   string    `json:"runner_key_sha256"`
		Assessor string    `json:"assessor_key_sha256"`
		Snapshot string    `json:"candidate_snapshot_sha256"`
		Policy   string    `json:"coverage_policy_sha256"`
	}{"krino.candidate-evidence/v1", order, hashHex(raw), hashHex(block.Bytes), p.Authentication.KeyDigest, p.Digest, p.Authentication.PolicyDigest})
}
