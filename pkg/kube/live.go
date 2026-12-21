package kube

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/kubeclient"
	"k8s.io/apimachinery/pkg/util/validation"
)

// RuntimeReader is installed on a separate operator host. Nothing in a
// browser request can select a URL, namespace, token or additional API kind.
type RuntimeReader struct {
	PolicyPins   []ResourcePin `json:"policy_pins,omitzero"`
	SystemUID    string        `json:"system_uid,omitzero"`
	NamespaceUID string        `json:"namespace_uid,omitzero"`
	EverySeconds int           `json:"every_seconds,omitzero"`
	Alias        string        `json:"alias"`
	Namespace    string        `json:"namespace"`
	Server       string        `json:"server"`
	CA           []byte        `json:"ca"`
	Token        string        `json:"token"`
	Controllers  bool          `json:"controllers"`
	Nodes        bool          `json:"nodes"`
}

type ReaderScope struct {
	PolicyCount  int    `json:"policy_count,omitzero"`
	ClusterPins  int    `json:"cluster_pins,omitzero"`
	PolicySHA256 string `json:"policy_sha256,omitzero"`
	SystemUID    string `json:"system_uid,omitzero"`
	NamespaceUID string `json:"namespace_uid,omitzero"`
	EverySeconds int    `json:"every_seconds,omitzero"`
	Alias        string `json:"alias"`
	Namespace    string `json:"namespace"`
	Identity     string `json:"identity"`
	Controllers  bool   `json:"controllers"`
	Nodes        bool   `json:"nodes"`
}

type ReaderSnapshot struct {
	Policy    []PolicyObservation `json:"policy,omitzero"`
	History   []RuntimeSample     `json:"history,omitzero"`
	Delta     *RuntimeDelta       `json:"delta,omitzero"`
	Scope     ReaderScope         `json:"scope"`
	Captured  time.Time           `json:"captured"`
	Omitted   []string            `json:"omitted"`
	Inventory jsontext.Value      `json:"inventory"`
}

var errReader = errors.New("invalid scoped Kubernetes reader or incomplete collection")

func (r RuntimeReader) client() (*kubeclient.Client, ReaderScope, error) {
	var empty ReaderScope
	u, err := url.Parse(r.Server)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(r.Server, "?#") ||
		len(validation.IsDNS1123Label(r.Alias)) > 0 || len(validation.IsDNS1123Label(r.Namespace)) > 0 || len(r.Token) > 8192 || !bearerPattern.MatchString(r.Token) || len(r.CA) == 0 || len(r.CA) > 65536 {
		return nil, empty, errReader
	}
	c, err := kubeclient.New(kubeclient.Config{Server: r.Server, CAData: r.CA, Token: r.Token, Timeout: 4 * time.Second, ResponseLimit: 8 << 20, Direct: true})
	if err != nil {
		return nil, empty, errReader
	}
	id := checksum([]byte(r.Server + "\n" + r.Namespace + "\n" + checksum(r.CA)))
	if r.SystemUID != "" || r.NamespaceUID != "" {
		if !uidFormat.MatchString(r.SystemUID) || !uidFormat.MatchString(r.NamespaceUID) || (r.Namespace == "kube-system") != (r.NamespaceUID == r.SystemUID) {
			return nil, empty, errReader
		}
		id = checksum([]byte(id + "\n" + r.SystemUID + "\n" + r.NamespaceUID))
	}
	if r.EverySeconds != 0 && (r.EverySeconds < 300 || r.EverySeconds > 86400) {
		return nil, empty, errReader
	}
	hash, cluster, err := policyFingerprint(r.PolicyPins)
	if err != nil || hash != "" && r.SystemUID == "" {
		return nil, empty, errReader
	}
	if hash != "" {
		id = checksum([]byte(id + "\npolicy-pins/v1\n" + hash))
	}
	return c, ReaderScope{PolicyCount: len(r.PolicyPins), ClusterPins: cluster, PolicySHA256: hash, Alias: r.Alias, Namespace: r.Namespace, Identity: id, Controllers: r.Controllers, Nodes: r.Nodes, SystemUID: r.SystemUID, NamespaceUID: r.NamespaceUID, EverySeconds: r.EverySeconds}, nil
}

// Read exactly the two namespace identities authorized by the operator.
// kube-system is a provisioning marker, not a globally unique cluster ID.
func (r RuntimeReader) confirmScope(ctx context.Context, c *kubeclient.Client) error {
	if r.SystemUID == "" {
		return nil
	}
	for ns, expected := range map[string]string{"kube-system": r.SystemUID, r.Namespace: r.NamespaceUID} {
		var nsObject struct {
			Kind    string     `json:"kind"`
			Version string     `json:"apiVersion"`
			Meta    exportMeta `json:"metadata"`
		}
		if c.Get(ctx, "/api/v1/namespaces/"+ns, &nsObject) != nil || nsObject.Version != "v1" || nsObject.Kind != "Namespace" || nsObject.Meta.Name != ns || nsObject.Meta.UID != expected || nsObject.Meta.Deleting != "" {
			return errReader
		}
	}
	return nil
}

type readerResource struct{ group, version, kind string }

func (r RuntimeReader) collect(ctx context.Context) (ReaderSnapshot, error) {
	var out ReaderSnapshot
	c, scope, err := r.client()
	if err != nil {
		return out, err
	}
	if r.confirmScope(ctx, c) != nil {
		return out, errReader
	}
	resources := []readerResource{{"/api/v1", "v1", "Pod"}}
	if r.Controllers {
		for _, kind := range []string{"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet"} {
			resources = append(resources, readerResource{"/apis/apps/v1", "apps/v1", kind})
		}
		for _, kind := range []string{"Job", "CronJob"} {
			resources = append(resources, readerResource{"/apis/batch/v1", "batch/v1", kind})
		}
	}
	if r.Nodes {
		resources = append(resources, readerResource{"/api/v1", "v1", "Node"})
	}
	out.Scope = scope
	out.Captured = time.Now().UTC()
	var inputs [][]byte
	bytesLeft, count := 16<<20, 2048
	for _, res := range resources {
		path := res.group
		if res.kind != "Node" {
			path += "/namespaces/" + r.Namespace
		}
		path += "/" + strings.ToLower(res.kind) + "s"
		var items nativeEntries = make(nativeEntries, 0)
		pages := map[string]bool{}
		token, revision := "", ""
		for {
			if len(pages) >= 24 || pages[token] || len(token) > 4096 {
				return ReaderSnapshot{}, errReader
			}
			pages[token] = true
			var raw jsontext.Value
			p := path + "?limit=100"
			if token != "" {
				p += "&continue=" + url.QueryEscape(token)
			}
			if err := c.Get(ctx, p, &raw); err != nil {
				if res.kind != "Pod" && token == "" && (kubeclient.IsForbidden(err) || kubeclient.IsNotFound(err)) {
					out.Omitted = append(out.Omitted, res.kind)
					items = nil
					break
				}
				return ReaderSnapshot{}, errReader
			}
			bytesLeft -= len(raw)
			var page struct {
				Kind    string `json:"kind"`
				Version string `json:"apiVersion"`
				Meta    struct {
					Next      string `json:"continue"`
					Revision  string `json:"resourceVersion"`
					Remaining int    `json:"remainingItemCount"`
				} `json:"metadata"`
				Items nativeEntries `json:"items"`
			}
			if bytesLeft < 0 || json.Unmarshal(raw, &page) != nil || page.Kind != res.kind+"List" || page.Version != res.version || page.Items == nil ||
				page.Meta.Revision == "" || revision != "" && revision != page.Meta.Revision || page.Meta.Next == "" && page.Meta.Remaining != 0 || len(page.Items) > count {
				return ReaderSnapshot{}, errReader
			}
			count -= len(page.Items)
			items = append(items, page.Items...)
			revision, token = page.Meta.Revision, page.Meta.Next
			if token == "" {
				break
			}
		}
		if items != nil {
			b, err := json.Marshal(map[string]any{"apiVersion": res.version, "kind": res.kind + "List", "items": items})
			if err != nil {
				return ReaderSnapshot{}, errReader
			}
			inputs = append(inputs, b)
		}
	}
	out.Policy, err = r.readPolicy(ctx, c, bytesLeft)
	if err != nil {
		return ReaderSnapshot{}, errReader
	}
	data, _, err := runtimeList(r.Alias, r.Namespace, inputs, true)
	if err != nil {
		return ReaderSnapshot{}, errReader
	}
	if r.confirmScope(ctx, c) != nil {
		return ReaderSnapshot{}, errReader
	}
	out.Inventory = data
	return out, nil
}

type ReaderQuery struct {
	Action   string `json:"action"`
	Alias    string `json:"alias,omitzero"`
	Identity string `json:"identity,omitzero"`
	Nonce    string `json:"nonce"`
}

type ReaderReply struct {
	Ownership *GitOwnership     `json:"ownership,omitzero"`
	Schedule  []RuntimeProgress `json:"schedule,omitzero"`
	Until     time.Time         `json:"until,omitzero"`
	Query     ReaderQuery       `json:"query"`
	Scopes    []ReaderScope     `json:"scopes,omitzero"`
	Snapshot  *ReaderSnapshot   `json:"snapshot,omitzero"`
	Failure   string            `json:"failure,omitzero"`
	Trial     *CanaryStatus     `json:"trial,omitzero"`
}

type ReaderRecord struct {
	Key       []byte `json:"key"`
	Message   []byte `json:"message"`
	Signature []byte `json:"signature"`
}

const readerDomain = "krino/runtime-collector/v1\n"

func FreshQuery(action, alias, identity string) ReaderQuery {
	var b [32]byte
	rand.Read(b[:])
	return ReaderQuery{action, alias, identity, hex.EncodeToString(b[:])}
}

func (s ReaderRecord) Verify(q ReaderQuery, pin string) (ReaderReply, error) {
	var result ReaderReply
	if !hexPin.MatchString(q.Nonce) || len(s.Key) != ed25519.PublicKeySize || checksum(s.Key) != pin ||
		!ed25519.Verify(s.Key, append([]byte(readerDomain), s.Message...), s.Signature) ||
		json.Unmarshal(s.Message, &result, json.RejectUnknownMembers(true)) != nil || result.Query != q {
		return ReaderReply{}, errReader
	}
	if result.Ownership != nil && !result.Ownership.matches(q) {
		return ReaderReply{}, errReader
	}
	if x := result.Snapshot; x != nil {
		age := time.Since(x.Captured)
		if !x.validPolicy() || (q.Action != "refresh" && q.Action != "saved") || q.Alias != x.Scope.Alias || q.Identity != x.Scope.Identity || age < -time.Minute ||
			(q.Action == "refresh" && age > time.Minute) || (q.Action == "saved" && (x.Scope.NamespaceUID == "" || x.Scope.SystemUID == "" || !result.Until.After(time.Now()) || result.Until.Sub(x.Captured) > 7*24*time.Hour)) {
			return ReaderReply{}, errReader
		}
	} else if result.Scopes != nil && q.Action != "catalog" {
		return ReaderReply{}, errReader
	}
	return result, nil
}

func (r ReaderReply) sign(key ed25519.PrivateKey) (ReaderRecord, error) {
	msg, err := json.Marshal(r, json.Deterministic(true))
	if err != nil {
		return ReaderRecord{}, errReader
	}
	return ReaderRecord{slices.Clone(key[32:]), msg, ed25519.Sign(key, append([]byte(readerDomain), msg...))}, nil
}
