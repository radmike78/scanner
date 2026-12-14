package console

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// A single preprovisioned, disposable lab slot. A test approval is never
// a production deployment permission. The runner independently enforces
// single use and a rollback watchdog even if the client host disappears.
type labConfig struct {
	Schema      string `json:"schema"`
	Tenant      string `json:"tenant"`
	Port        int    `json:"port"`
	CA          string `json:"ca"`
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
	Authority   string `json:"authority_ed25519"`
}
type labRequest struct {
	Schema string    `json:"schema"`
	Trial  string    `json:"trial"`
	Order  TestOrder `json:"order"`
	Permit []byte    `json:"permit"`
}
type labState struct {
	Trial    string `json:"trial"`
	Order    string `json:"order_sha256"`
	Phase    string `json:"phase"`
	Manifest string `json:"manifest"`
	Healthy  bool   `json:"healthy"`
}

var ErrRollback = errors.New("lab baseline recovery unconfirmed")
var ErrTrial = errors.New("lab trial failed with confirmed baseline")

// ExerciseTest must receive a newly reconstructed database order. A distinct
// change authority countersigns these exact bytes. No command, image URL,
// credentials for a registry, or production destination is accepted.
func ExerciseTest(ctx context.Context, o TestOrder, path, signature string) ([]byte, error) {
	// Leave the entire recovery window within the authorization even if
	// the test loses its reply. Never reserve an expired or future order.
	const testBudget = 45 * time.Second
	const recoveryBudget = 32 * time.Second
	now := time.Now()
	if o.Schema != "krino.test-order/v1" || o.Approved.IsZero() || now.Before(o.Approved) ||
		!now.Add(testBudget+recoveryBudget).Before(o.Expires) || o.Expires.After(o.Approved.Add(24*time.Hour)) {
		return nil, errTransition
	}
	raw, err := privateFile(path, 16384)
	var c labConfig
	if err != nil || json.Unmarshal(raw, &c, json.RejectUnknownMembers(true)) != nil || c.Schema != "krino.lab/v1" || c.Port < 1024 || c.Port > 65535 || c.Tenant != o.Tenant || len(o.members) == 0 || o.Checkpoint.Events < 1 || !manifest(o.Baseline) || !manifest(o.Candidate) || o.Baseline == o.Candidate {
		return nil, errConfig
	}
	key, ok := canonical(c.Authority)
	if !ok || len(key) != ed25519.PublicKeySize || bytes.Equal(key, make([]byte, 32)) {
		return nil, errConfig
	}
	der, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(key))
	if err != nil || o.members[hashHex(der)].ws != nil {
		return nil, errConfig
	}
	sig, err := privateFile(signature, ed25519.SignatureSize)
	data, e := o.Bytes()
	if err != nil || e != nil || !ed25519.Verify(key, data, sig) {
		return nil, errTransition
	}
	crt, err := privateFile(c.Certificate, 65536)
	if err != nil {
		return nil, errConfig
	}
	secret, err := privateFile(c.Key, 65536)
	if err != nil {
		return nil, errConfig
	}
	pair, err := tls.X509KeyPair(crt, secret)
	if err != nil || pair.Leaf == nil || bytes.Equal(pair.Leaf.RawSubjectPublicKeyInfo, der) || o.members[hashHex(pair.Leaf.RawSubjectPublicKeyInfo)].ws != nil {
		return nil, errConfig
	}
	client, err := deviceClient(c.CA, pair)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	nonce := make([]byte, 32)
	rand.Read(nonce)
	trial := hex.EncodeToString(nonce)
	body, err := json.Marshal(labRequest{"krino.lab-request/v1", trial, o, sig})
	if err != nil {
		return nil, err
	}
	id := hashHex(data)
	call := func(parent context.Context, op, manifest string) bool {
		endpoint := fmt.Sprintf("https://127.0.0.1:%d/v1/lab/%s", c.Port, op)
		req, err := http.NewRequestWithContext(parent, "POST", endpoint, bytes.NewReader(body))
		if err != nil {
			return false
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := client.Do(req)
		if err != nil {
			return false
		}
		defer res.Body.Close()
		if res.StatusCode != 200 || len(res.Header.Values("Content-Type")) != 1 || res.Header.Get("Content-Type") != "application/json" || len(res.Header.Values("Content-Encoding")) != 0 {
			return false
		}
		raw, err := io.ReadAll(io.LimitReader(res.Body, 4097))
		var state labState
		return err == nil && len(raw) <= 4096 && json.Unmarshal(raw, &state, json.RejectUnknownMembers(true)) == nil && state.Trial == trial && state.Order == id && state.Phase == op && state.Healthy && state.Manifest == manifest
	}
	if !call(ctx, "reserve", o.Baseline) {
		return nil, errTransition
	}
	// Reserve is side-effect free for workloads, with an expiring lock.
	// Always reconcile after sending a test, even if the reply was lost.
	deadline := time.Now().Add(testBudget)
	if ctx.Err() != nil || !deadline.Add(recoveryBudget).Before(o.Expires) {
		return nil, errTransition
	}
	testCtx, cancel := context.WithDeadline(ctx, deadline)
	passed := call(testCtx, "test", o.Candidate)
	cancel()
	rollback, end := context.WithTimeout(context.Background(), recoveryBudget)
	defer end()
	restored := call(rollback, "restore", o.Baseline)
	confirmed := call(rollback, "inspect", o.Baseline)
	if !restored || !confirmed {
		return nil, ErrRollback
	}
	if !passed || ctx.Err() != nil || !time.Now().Before(o.Expires) {
		return nil, ErrTrial
	}
	return json.Marshal(struct {
		Schema   string `json:"schema"`
		Trial    string `json:"trial"`
		Order    string `json:"order_sha256"`
		Baseline string `json:"restored_manifest"`
	}{"krino.lab-observation/v1", trial, id, o.Baseline})
}
