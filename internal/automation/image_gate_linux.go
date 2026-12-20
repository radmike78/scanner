package automation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/plan"
)

// Only the signed, closed Python contract is eligible. Approval does not
// carry commands, credentials, paths or a choice of worker.
type buildOffer struct {
	Job      string `json:"job"`
	Original string `json:"original"`
	Plan     string `json:"plan"`
}

func (o buildOffer) identity() string {
	b, err := json.Marshal(o)
	if err != nil {
		return ""
	}
	return digest(b)
}

func gatePublic(raw []byte) ed25519.PublicKey {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" || len(rest) != 0 || !bytes.Equal(pem.EncodeToMemory(block), raw) {
		return nil
	}
	key, _ := x509.ParsePKIXPublicKey(block.Bytes)
	pub, _ := key.(ed25519.PublicKey)
	return pub
}

// One signature covers the isolated build and return to this exact baseline.
// Older receipts remain replayable without asserting recovery authorization.
func (p imagePlan) decisionPurpose(action string) string {
	if action == "approve" && p.RecoveryReview {
		return "approve-recovery"
	}
	return action
}

func gateDecision(raw []byte, pub ed25519.PublicKey, action, id string, p imagePlan, now int64) (string, int64) {
	n := len(raw) - ed25519.SignatureSize
	if n <= 0 || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, raw[:n], raw[n:]) {
		return "", 0
	}
	fields := strings.Split(string(raw[:n]), " ")
	if len(fields) != 5 || fields[0] != "krino-build-v1" || fields[1] != p.decisionPurpose(action) || fields[2] != id || !hash.MatchString(fields[3]) {
		return "", 0
	}
	stamp, err := strconv.ParseInt(fields[4], 10, 64)
	if err != nil || stamp < p.Issued || stamp >= p.Expires || stamp > now {
		return "", 0
	}
	return fields[3], stamp
}

func (d packet) approvedBuild(p imagePlan, o buildOffer, now int64) bool {
	pub := gatePublic(d.bound("console.pem", 512, p.Console))
	analyst, requested := gateDecision(d.get("request", 512), pub, "request", o.identity(), p, now)
	reviewer, approved := gateDecision(d.get("approve", 512), pub, "approve", o.identity(), p, now)
	return analyst != "" && reviewer != "" && analyst != reviewer && approved >= requested
}

type buildView struct {
	RecoveryReview                  bool
	Offer                           buildOffer
	Identity, Repair, State, Tenant string
	Expires                         int64
	Proposal                        *plan.PythonPlan
	Targets                         map[string]string
	Result                          *ImageReview `json:"result,omitempty"`
	Negative                        *ImageReview `json:"negative,omitempty"`
	Actions                         []string
}

type buildCommand struct{ Action, Identity, Repair string }

// BuildGate serves one provisioned tenant and nonce. The caller must be the
// authenticated private console proxy. Every mount has a fixed purpose.
type BuildScope func(ctx context.Context, link, original, workload, repair string) bool

func BuildGate(root, tenant string, scope BuildScope) http.HandlerFunc {
	var mu sync.Mutex
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		role, actor := r.Header.Get("X-Local-Role"), r.Header.Get("X-Local-Key")
		if (role != "analyst" && role != "approver") || !hash.MatchString(actor) {
			http.Error(w, "Authentication required", 403)
			return
		}
		if !mu.TryLock() {
			http.Error(w, "Review busy", 429)
			return
		}
		defer mu.Unlock()
		var cmd buildCommand
		if r.Method == "POST" {
			raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 512))
			if e != nil || !imageDecode(raw, &cmd) || cmd.Action == "" {
				http.Error(w, "Invalid decision", 400)
				return
			}
		} else if r.Method != "GET" {
			http.Error(w, "Invalid method", 405)
			return
		}
		if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) && r.Method == "GET" {
			w.WriteHeader(204)
			return
		}
		check := func(p imagePlan, repair string) bool {
			if tenant == "evaluation" {
				return scope == nil
			}
			if tenant != "local" || scope == nil {
				return false
			}
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			defer cancel()
			return scope(ctx, p.Link, p.Original, p.Workload, repair) && ctx.Err() == nil && time.Now().Unix() < p.Expires
		}
		v, err := inspectBuild(root, tenant, role, digest([]byte(actor)), cmd, time.Now().Unix(), check)
		if err != nil {
			http.Error(w, "Build unavailable, expired or mismatched. No approval confirmed.", 409)
			return
		}
		if cmd.Action != "" {
			w.WriteHeader(204)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.MarshalWrite(w, v)
	}
}

func inspectBuild(root, tenant, role, actor string, cmd buildCommand, now int64, check func(imagePlan, string) bool) (*buildView, error) {
	dir, err := fileguard.LocalRoot(root, true)
	if err != nil {
		return nil, denied
	}
	defer dir.Close()
	var dirs []packet
	defer func() {
		for _, d := range dirs {
			_ = d.root.Close()
		}
	}()
	for _, name := range []string{"control", "source", "progress", "decisions"} {
		sub, e := fileguard.Child(dir, name)
		if e != nil {
			return nil, denied
		}
		dirs = append(dirs, packet{sub})
	}
	control, src, status, dec := dirs[0], dirs[1], dirs[2], dirs[3]
	authority := strings.TrimSpace(string(control.get("authority.pin", 65)))
	signer := gatePublic(src.bound("authority.pem", 512, authority))
	raw := src.get("plan.json", 16384)
	var p imagePlan
	if len(signer) == 0 || !ed25519.Verify(signer, raw, src.get("plan.sig", 64)) || !imageDecode(raw, &p) || p.Schema != "krino.image-lab/v1" || p.Tenant != tenant || p.Issued <= 0 || p.Issued > now || p.Expires <= p.Issued || p.Expires-p.Issued > 3600 || !hash.MatchString(p.Nonce) || !hash.MatchString(p.Console) || p.Console == authority {
		return nil, denied
	}
	pub := gatePublic(dec.bound("console.pem", 512, p.Console))
	var o buildOffer
	if len(pub) == 0 || !imageDecode(status.get("offer.json", 512), &o) || o.Plan != digest(raw) || !hash.MatchString(o.Job) {
		return nil, denied
	}
	var job imageJob
	for _, item := range p.Jobs {
		if digest(item) == o.Job && !imageDecode(item, &job) {
			return nil, denied
		}
	}
	var proposal plan.PythonPlan
	if job.Action != pythonAction || job.Platform != "linux/amd64" || job.Family != "alpine" || job.Negative || !imageDecode(src.bound("python-plan.json", 8192, job.Inputs["python-plan.json"]), &proposal) || len(proposal.Direct) != 2 || len(job.Targets) != 2 {
		return nil, denied
	}
	inputs := map[string][]byte{}
	for _, name := range []string{"requirements.in", "requirements.txt"} {
		h := job.Inputs[name]
		inputs[h] = src.bound(name, 8192, h)
	}
	replay, _ := plan.CoordinatePython(inputs, proposal.Files)
	if !reflect.DeepEqual(replay, &proposal) {
		return nil, denied
	}
	for name, pair := range proposal.Direct {
		if !reflect.DeepEqual(job.Delta["python:"+name], pair[:]) {
			return nil, denied
		}
	}
	id := o.identity()
	if p.RecoveryReview && !p.RuntimeInventory {
		return nil, denied
	}
	v := &buildView{RecoveryReview: p.RecoveryReview, Offer: o, Identity: id, Tenant: tenant, Expires: p.Expires, Proposal: replay, Targets: job.Targets, Repair: replay.RepairDigest(tenant, job.Platform, o.Original, job.Targets)}
	if v.Repair == "" || (tenant == "local" && (p.Original != o.Original || !hash.MatchString(p.Workload) || p.Link == "")) {
		return nil, denied
	}
	actors := map[string]string{}
	for _, action := range []string{"request", "approve", "stop"} {
		if _, e := dec.root.Lstat(action); errors.Is(e, os.ErrNotExist) {
			continue
		}
		who, _ := gateDecision(dec.get(action, 512), pub, action, id, p, now)
		if who == "" {
			return nil, denied
		}
		actors[action] = who
	}
	if actors["approve"] != "" && !dec.approvedBuild(p, o, now) {
		return nil, denied
	}
	allowed := map[string]bool{}
	switch {
	case actors["stop"] != "":
		v.State = "Stopped · quarantined"
	case actors["request"] == "":
		v.State = "Ready for review"
		allowed["request"] = role == "analyst"
	case actors["approve"] == "":
		v.State = "Awaiting separate approval"
		allowed["approve"] = role == "approver" && actor != actors["request"]
		allowed["stop"] = true
	default:
		v.State = "Build authorized"
		if stage := string(status.get("stage", 64)); stage != "" {
			switch stage {
			case "Building", "Validating", "Recording evidence", "Quarantined":
				v.State = stage
			default:
				return nil, denied
			}
		}
		allowed["stop"] = true
		recorder := strings.TrimSpace(string(control.get("recorder.pin", 65)))
		if recorder != "" {
			pin := func(name string) string { return strings.TrimSpace(string(control.get(name+".pin", 65))) }
			layouts := ""
			if pin("assessor") != "" {
				layouts = filepath.Join(root, "layouts")
			}
			result, e := ReviewImage(filepath.Join(root, "public", "coordinated"), layouts, tenant, authority, recorder, pin("assessor"), pin("release"), pin("approver"), time.Unix(now, 0))
			if e != nil || result.RepairDigest != v.Repair || result.Record.Job != o.Job || result.Record.Plan != o.Plan {
				return nil, denied
			}
			result.MatchedRepair = true
			v.Result = &result
			// A change to the candidate or assessment invalidates a prior disposition.
			v.Identity = digest([]byte(id + result.RecordDigest + ":" + result.AssessmentDigest))
			for _, action := range []string{"refer", "reject"} {
				if _, e := dec.root.Lstat(action); errors.Is(e, os.ErrNotExist) {
					continue
				}
				who, _ := gateDecision(dec.get(action, 512), pub, action, v.Identity, p, now)
				if who == "" {
					return nil, denied
				}
				actors[action] = who
			}
			v.State = "Signed evidence · on hold"
			if !result.Application || !result.Recovery {
				v.State = "Quarantined"
			}
			if negative, e := ReviewImage(filepath.Join(root, "public", "negative"), "", tenant, authority, recorder, "", "", "", time.Unix(now, 0)); e == nil && negative.Record.Plan == o.Plan && negative.Record.State == "quarantined" {
				v.Negative = &negative
			}
			allowed["stop"] = false
			if actors["reject"] != "" {
				v.State = "Rejected · quarantined"
			} else if actors["refer"] != "" && result.Approved {
				v.State = "Referred for separate review"
			} else {
				allowed["reject"] = role == "approver"
				allowed["refer"] = role == "approver" && result.Qualified && result.Approved && result.Signed && len(result.Holds) == 0
			}
		}
	}
	if now >= p.Expires {
		v.State = "Expired · historical only"
		allowed = nil
	}
	for _, action := range []string{"request", "approve", "stop", "reject", "refer"} {
		if allowed[action] {
			v.Actions = append(v.Actions, action)
		}
	}
	if cmd.Action == "" {
		return v, nil
	}
	if cmd.Identity != v.Identity || cmd.Repair != v.Repair {
		return nil, denied
	}
	if cmd.Action == "approve-recovery" {
		if !p.RecoveryReview {
			return nil, denied
		}
		cmd.Action = "approve"
	} else if cmd.Action == "approve" && p.RecoveryReview {
		return nil, denied
	}
	if actors[cmd.Action] == actor {
		return v, nil
	}
	if !allowed[cmd.Action] || (cmd.Action != "stop" && cmd.Action != "reject" && !check(p, v.Repair)) {
		return nil, denied
	}
	block, _ := pem.Decode(control.get("console.key", 512))
	if block == nil {
		return nil, denied
	}
	key, _ := x509.ParsePKCS8PrivateKey(block.Bytes)
	priv, ok := key.(ed25519.PrivateKey)
	if !ok || !priv.Public().(ed25519.PublicKey).Equal(pub) {
		return nil, denied
	}
	data := []byte(fmt.Sprintf("krino-build-v1 %s %s %s %d", p.decisionPurpose(cmd.Action), v.Identity, actor, now))
	// Publish complete decision files without replacing an existing decision.
	tmp := cmd.Action + ".pending"
	if err := reserve(dec.root, tmp, append(data, ed25519.Sign(priv, data)...)); err != nil {
		return nil, denied
	}
	if dec.root.Link(tmp, cmd.Action) != nil || dec.root.Remove(tmp) != nil {
		return nil, denied
	}
	folder, e := dec.root.Open(".")
	if e != nil {
		return nil, denied
	}
	return v, errors.Join(folder.Sync(), folder.Close())
}
