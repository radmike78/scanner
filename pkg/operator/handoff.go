package operator

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/radmike78/scanner/internal/privatefile"
	"github.com/radmike78/scanner/pkg/report"
	"k8s.io/apimachinery/pkg/labels"
)

var errHandoff = errors.New("operator inventory handoff unavailable")
var runtimeDigest = regexp.MustCompile(`(?:^|@|://)sha256:([a-f0-9]{64})$`)

type handoff struct {
	policy []byte
	scope  report.PodPolicy
	key    ed25519.PrivateKey
	dir    string
	falco  string
}

// ConfigureHandoff pins administrator-supplied scope and signing material.
// Only the resulting sanitized inventory and its signature cross to the
// intake host. No database password or registry permission enters the operator.
func (c *Controller) ConfigureHandoff(policyPath, keyPath, dir string) error {
	raw, err := privatefile.Read(policyPath, 8192)
	if err != nil {
		return errHandoff
	}
	scope, err := report.ParsePodPolicy(raw, time.Now())
	if err != nil || scope.Namespace != c.namespace {
		return errHandoff
	}
	key, err := readKey(keyPath)
	if err != nil {
		return errHandoff
	}
	pub, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(pub)) != scope.Producer {
		return errHandoff
	}
	if !privateDirectory(dir) {
		return errHandoff
	}
	c.out = &handoff{policy: raw, scope: scope, key: key, dir: dir}
	return nil
}

func readKey(keyPath string) (ed25519.PrivateKey, error) {
	data, err := privatefile.Read(keyPath, 4096)
	if err != nil {
		return nil, errHandoff
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
		return nil, errHandoff
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, errHandoff
	}
	return key, nil
}

// ExportFalco runs outside the operator and has no cluster credentials.
func ExportFalco(policyPath, keyPath, input string, now time.Time) ([]byte, error) {
	policy, err := privatefile.Read(policyPath, 8192)
	if err != nil {
		return nil, errHandoff
	}
	key, err := readKey(keyPath)
	if err != nil {
		return nil, errHandoff
	}
	raw, err := privatefile.Read(input, 4<<20)
	if err != nil {
		return nil, errHandoff
	}
	return report.SignFalco(policy, raw, key, now)
}

// ConfigureFalco requires both a pinned sensor and a read-only input path.
func (c *Controller) ConfigureFalco(path string) error {
	if c.out == nil || c.out.scope.Sensor == "" {
		if path != "" {
			return errHandoff
		}
		return nil
	}
	if !filepath.IsAbs(path) {
		return errHandoff
	}
	c.out.falco = path
	return nil
}

func privateDirectory(dir string) bool {
	st, err := os.Lstat(dir)
	return err == nil && filepath.IsAbs(dir) && st.IsDir() && st.Mode().Perm() == 0700
}

type podSecurity struct {
	Privileged     bool
	WindowsOptions struct{ HostProcess bool }
}
type declared struct {
	Name            string
	SecurityContext podSecurity
}
type podSpec struct {
	HostPID, HostIPC, HostNetwork                   bool
	SecurityContext                                 podSecurity
	Volumes                                         []struct{ HostPath *struct{} }
	Containers, InitContainers, EphemeralContainers []declared
}

func projectPod(p pod) (report.PodRecord, error) {
	s := p.Spec
	if len(s.Containers) == 0 {
		return report.PodRecord{}, errHandoff
	}
	r := report.PodRecord{UID: p.Metadata.UID, HostAccess: s.HostPID || s.HostIPC || s.HostNetwork || s.SecurityContext.WindowsOptions.HostProcess}
	for _, v := range s.Volumes {
		r.HostAccess = r.HostAccess || v.HostPath != nil
	}
	names := map[string]bool{}
	for _, group := range [][]declared{s.Containers, s.InitContainers, s.EphemeralContainers} {
		for _, c := range group {
			if c.Name == "" || names[c.Name] {
				return r, errHandoff
			}
			names[c.Name] = true
			r.Containers++
			r.HostAccess = r.HostAccess || c.SecurityContext.Privileged || c.SecurityContext.WindowsOptions.HostProcess
		}
	}
	r.Unresolved = r.Containers
	for _, group := range [][]container{p.Status.ContainerStatuses, p.Status.InitContainerStatuses, p.Status.EphemeralContainerStatuses} {
		for _, c := range group {
			if !names[c.Name] {
				return r, errHandoff
			}
			delete(names, c.Name)
			if m := runtimeDigest.FindStringSubmatch(c.ImageID); m != nil {
				r.Images = append(r.Images, m[1])
				r.Unresolved--
			}
		}
	}
	slices.Sort(r.Images)
	r.Images = slices.Compact(r.Images)
	return r, nil
}

func (h *handoff) write(ctx context.Context, pods []pod, sels []labels.Selector, at time.Time) error {
	var records []report.PodRecord
	for _, p := range pods {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if p.Metadata.DeletionTimestamp != nil {
			continue
		}
		for _, sel := range sels {
			if !sel.Matches(labels.Set(p.Metadata.Labels)) {
				continue
			}
			r, err := projectPod(p)
			if err != nil {
				return err
			}
			records = append(records, r)
			break
		}
	}
	var body []byte
	var err error
	if h.falco != "" {
		input, e := privatefile.Read(h.falco, 256<<10)
		if e != nil {
			return errHandoff
		}
		body, err = report.PodSnapshotWithFalco(h.policy, at, records, input)
	} else {
		body, err = report.PodSnapshot(h.policy, at, records)
	}
	if err != nil || len(body) > 4<<20 || !privateDirectory(h.dir) || ctx.Err() != nil {
		return errHandoff
	}
	sig := ed25519.Sign(h.key, body)
	// A read across the two renames fails signature validation. The timer
	// retries on its next pass. Never publish a signature before its payload.
	for _, item := range []struct {
		name string
		data []byte
	}{{"snapshot.json", body}, {"snapshot.sig", sig}} {
		f, err := os.CreateTemp(h.dir, ".handoff-*")
		if err != nil {
			return errHandoff
		}
		defer os.Remove(f.Name())
		_, err = f.Write(item.data)
		if err == nil {
			err = f.Sync()
		}
		if closed := f.Close(); err != nil || closed != nil || os.Rename(f.Name(), filepath.Join(h.dir, item.name)) != nil {
			return errHandoff
		}
	}
	dir, err := os.Open(h.dir)
	if err != nil {
		return errHandoff
	}
	defer dir.Close()
	return dir.Sync()
}
