package main

import (
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/internal/privatefile"
	"github.com/radmike78/scanner/pkg/kube"
	"github.com/radmike78/scanner/pkg/report"
)

func exportRuntime(args []string) error {
	fs := flag.NewFlagSet("integrate export-runtime", flag.ContinueOnError)
	cluster := fs.String("cluster", "", "cluster alias for the inventory")
	ns := fs.String("namespace", "", "one authorized namespace")
	output := fs.String("output", "", "new console inventory JSON file")
	var inputs multiFlag
	fs.Var(&inputs, "input", "private native Kubernetes JSON list, repeat for each kind")
	var scope runtimeScope
	fs.StringVar(&scope.Policy, "policy", "", "administrator-approved pod policy")
	fs.StringVar(&scope.Key, "operator-key", "", "pinned operator public key")
	fs.StringVar(&scope.Snapshot, "snapshot", "", "operator snapshot JSON")
	fs.StringVar(&scope.Signature, "signature", "", "detached operator signature")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *cluster == "" || *ns == "" || len(inputs) == 0 || len(inputs) > 16 || *output == "" {
		return errors.New("integrate export-runtime requires --cluster --namespace --input and --output")
	}
	if _, err := os.Lstat(*output); !os.IsNotExist(err) {
		return errors.New("choose a new output path in a private directory")
	}
	var data [][]byte
	remaining := 16 << 20
	for _, input := range inputs {
		raw, err := runtimeInput(input, int64(min(8<<20, remaining)))
		if err != nil {
			return err
		}
		remaining -= len(raw)
		data = append(data, raw)
	}
	raw, review, err := kube.RuntimeList(*cluster, *ns, data)
	if err != nil {
		return err
	}
	note := "No operator snapshot comparison requested."
	check := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "policy", "operator-key", "snapshot", "signature":
			check = true
		}
	})
	if check {
		note, err = scope.compare(review, *ns, time.Now())
		if err != nil {
			return err
		}
	}
	if err := fileguard.Store(*output, raw); err != nil {
		return err
	}
	fmt.Printf("Unsigned console export · Pods %d · Containers %d · SHA-256 %s\n%s\n", review.Pods, len(review.Rows), review.SHA256, note)
	return nil
}

func runtimeInput(name string, limit int64) ([]byte, error) {
	path, err := filepath.Abs(name)
	if err != nil || name == "" {
		return nil, errors.New("select private runtime export inputs")
	}
	return privatefile.Read(path, limit)
}

type runtimeScope struct{ Policy, Key, Snapshot, Signature string }

// This comparison cannot promote an unsigned file to authenticated workload
// context. The operator signs digest sets, not per-container associations.
func (s runtimeScope) compare(view kube.ExportInventory, ns string, now time.Time) (string, error) {
	if s.Policy == "" || s.Key == "" || s.Snapshot == "" || s.Signature == "" {
		return "", errors.New("operator comparison requires --policy --operator-key --snapshot and --signature")
	}
	policy, err := runtimeInput(s.Policy, 8192)
	if err != nil {
		return "", err
	}
	scope, err := report.ParsePodPolicy(policy, now)
	if err != nil || scope.Cluster != view.Cluster || scope.Namespace != ns {
		return "", errors.New("operator policy unavailable, expired or outside export scope")
	}
	key, err := runtimeInput(s.Key, 4096)
	if err != nil {
		return "", err
	}
	snapshot, err := runtimeInput(s.Snapshot, 4<<20)
	if err != nil {
		return "", err
	}
	sig, err := runtimeInput(s.Signature, 64)
	if err != nil {
		return "", err
	}
	verified, err := report.VerifyPodSnapshot(snapshot, sig, key, policy, now)
	if err != nil {
		return "", err
	}
	var inventory struct {
		Assets []struct {
			Posture report.Posture `json:"posture"`
		} `json:"assets"`
	}
	if json.Unmarshal(snapshot, &inventory) != nil {
		return "", errors.New("operator snapshot unavailable")
	}
	groups := map[string][]string{}
	for _, row := range view.Rows {
		if row.Namespace != ns {
			return "", errors.New("inventory namespace mismatch")
		}
		groups[row.UID] = append(groups[row.UID], strings.TrimPrefix(row.Digest, "sha256:"))
	}
	var missing, incomplete, different, matched int
	for _, a := range inventory.Assets {
		pod := a.Posture.Cluster.Inventory
		images, found := groups[pod.UID]
		delete(groups, pod.UID)
		slices.Sort(images)
		switch {
		case !found:
			missing++
		case len(images) != pod.Containers:
			different++
		case pod.Unresolved > 0 || slices.Contains(images, ""):
			incomplete++
		case !slices.Equal(slices.Compact(images), pod.ImageDigests):
			different++
		default:
			matched++
		}
	}
	if missing+incomplete+different+len(groups) > 0 {
		return "", fmt.Errorf("operator Pod inventory mismatch. Matched %d, missing from export %d, export only %d, incomplete %d, differing counts or digests %d", matched, missing, len(groups), incomplete, different)
	}
	return fmt.Sprintf("Signed snapshot %s, policy %s, valid until %s. Matching Pod UIDs, counts and digest sets · %d. Names and per-container assignments remain unsigned.", verified.Digest, verified.Authentication.PolicyDigest, verified.Authentication.ValidUntil.UTC().Format(time.RFC3339), matched), nil
}
