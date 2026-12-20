package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/radmike78/scanner/internal/platform"
)

// The operator selects one private, local relay per subscription. There is
// no URL input, proxy, external fallback or message body from an API caller.
type relayPolicy struct {
	Schema     string   `json:"schema"`
	Tenant     string   `json:"tenant"`
	Socket     string   `json:"socket"`
	Key        string   `json:"ed25519"`
	Priorities []string `json:"priorities"`
	Owners     []string `json:"owners,omitempty"`
}
type relayMessage struct {
	Schema     string `json:"schema"`
	ID         string `json:"id"`
	Urgent     int    `json:"urgent"`
	High       int    `json:"high"`
	Other      int    `json:"other"`
	Deadlines  int    `json:"deadlines"`
	Exceptions int    `json:"exceptions"`
}
type relayResult struct {
	After    int64 `json:"after"`
	Accepted int   `json:"accepted_batches"`
	Filtered int   `json:"filtered_batches"`
	Tries    int   `json:"attempts"`
}

const badRelay = failure("private notification relay unavailable or acknowledgement invalid; retry from the last saved sequence")

func (p relayPolicy) validate(tenant, role string) (ed25519.PublicKey, error) {
	key, err := base64.RawURLEncoding.Strict().DecodeString(p.Key)
	if err != nil || base64.RawURLEncoding.EncodeToString(key) != p.Key || len(key) != ed25519.PublicKeySize || bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) ||
		p.Schema != "krino.fleet-relay/v1" || tenant == "" || p.Tenant != tenant || role != "manager" ||
		len(p.Owners) > 128 || len(p.Priorities) < 1 || len(p.Priorities) > 5 || !filepath.IsAbs(p.Socket) || filepath.Clean(p.Socket) != p.Socket {
		return nil, badRelay
	}
	for _, owner := range p.Owners {
		if owner == "" || len(owner) > 256 {
			return nil, badRelay
		}
	}
	levels := []string{"Urgent", "High", "Review", "Routine", "Reviewed"}
	for _, v := range p.Priorities {
		if !slices.Contains(levels, v) {
			return nil, badRelay
		}
	}
	return key, nil
}

func (p relayPolicy) message(batch platform.FleetBatch) ([]byte, error) {
	var msg relayMessage
	msg.Schema = "krino.fleet-counts/v1"
	for _, a := range batch.Alerts {
		if !slices.Contains(p.Priorities, a.Priority) || len(p.Owners) > 0 && !slices.Contains(p.Owners, a.Owner) {
			continue
		}
		switch a.Priority {
		case "Urgent":
			msg.Urgent++
		case "High":
			msg.High++
		default:
			msg.Other++
		}
		switch a.Kind {
		case "deadline_approaching", "deadline_missed":
			msg.Deadlines++
		case "exception_expiring", "exception_expired", "exception_review", "request_expired":
			msg.Exceptions++
		}
	}
	if msg.Urgent+msg.High+msg.Other == 0 {
		return nil, nil
	}
	scope, err := json.Marshal(struct {
		Policy relayPolicy
		Batch  platform.FleetBatch
	}{p, batch}, json.Deterministic(true))
	if err != nil {
		return nil, badRelay
	}
	msg.ID = fmt.Sprintf("%x", sha256.Sum256(scope))
	body, err := json.Marshal(msg)
	if err != nil {
		return nil, badRelay
	}
	return append(body, '\n'), nil
}

func (p relayPolicy) deliver(ctx context.Context, key ed25519.PublicKey, body []byte) bool {
	// A service-private directory protects socket selection. Authenticate the
	// exact packet receipt before permitting the caller to advance its cursor.
	dir, err := os.Lstat(filepath.Dir(p.Socket))
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
		return false
	}
	info, err := os.Lstat(p.Socket)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var dial net.Dialer
	conn, err := dial.DialContext(ctx, "unix", p.Socket)
	if err != nil {
		return false
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return false
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if n, err := conn.Write(body); err != nil || n != len(body) {
		return false
	}
	var ack [ed25519.SignatureSize]byte
	if _, err := io.ReadFull(conn, ack[:]); err != nil || ctx.Err() != nil {
		return false
	}
	return ed25519.Verify(key, body, ack[:])
}

func (p relayPolicy) forward(ctx context.Context, tenant, role string, after int64, batches []platform.FleetBatch) (relayResult, error) {
	key, err := p.validate(tenant, role)
	if err != nil {
		return relayResult{}, err
	}
	result := relayResult{After: after}
	for _, batch := range batches {
		if batch.Sequence <= result.After || ctx.Err() != nil {
			return relayResult{}, badRelay
		}
		msg, err := p.message(batch)
		if err != nil {
			return relayResult{}, err
		}
		if msg == nil {
			result.Filtered++
		} else {
			for i := 0; i < 3; i++ {
				result.Tries++
				if p.deliver(ctx, key, msg) {
					result.Accepted++
					break
				}
				if i == 2 {
					return relayResult{}, badRelay
				}
				select {
				case <-ctx.Done():
					return relayResult{}, badRelay
				case <-time.After(time.Duration(i+1) * 250 * time.Millisecond):
				}
			}
		}
		result.After = batch.Sequence
	}
	return result, nil
}
