package kube

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"
)

// RuntimeList reduces native typed lists from one authorized namespace to
// the console's input. It neither contacts a cluster nor asserts provenance.
func RuntimeList(cluster, namespace string, inputs [][]byte) ([]byte, ExportInventory, error) {
	return runtimeList(cluster, namespace, inputs, false)
}

func runtimeList(cluster, namespace string, inputs [][]byte, collected bool) ([]byte, ExportInventory, error) {
	var empty ExportInventory
	if len(validation.IsDNS1123Label(namespace)) != 0 || len(inputs) == 0 || len(inputs) > 16 {
		return nil, empty, invalidList
	}
	items := make([]exportItem, 0)
	aliases := map[string]string{}
	size := 0
	for _, raw := range inputs {
		size += len(raw)
		if len(raw) > 8<<20 || size > 16<<20 {
			return nil, empty, invalidList
		}
		var list struct {
			Version  string `json:"apiVersion"`
			Kind     string `json:"kind"`
			Metadata struct {
				Next      string `json:"continue"`
				Remaining int    `json:"remainingItemCount"`
			} `json:"metadata"`
			Items nativeEntries `json:"items"`
		}
		if json.Unmarshal(raw, &list) != nil || list.Items == nil || list.Metadata.Next != "" || list.Metadata.Remaining != 0 || len(items)+len(list.Items) > 2048 {
			return nil, empty, invalidList
		}
		kind, ok := strings.CutSuffix(list.Kind, "List")
		if !ok || !(list.Version == "v1" && (kind == "" || kind == "Pod" || kind == "Node") || controllerKind(kind, list.Version)) {
			return nil, empty, invalidList
		}
		for _, b := range list.Items {
			var item exportItem
			if json.Unmarshal(b, &item) != nil {
				return nil, empty, invalidList
			}
			if kind != "" {
				if item.Kind != "" && item.Kind != kind || item.Version != "" && item.Version != list.Version {
					return nil, empty, invalidList
				}
				item.Kind, item.Version = kind, list.Version
			}
			if err := item.redact(namespace, aliases); err != nil {
				return nil, empty, err
			}
			items = append(items, item)
		}
	}
	// Do not forward unrelated nodes. Preserve only the join between a Pod
	// and the operating system / architecture of its assigned Node.
	items = slices.DeleteFunc(items, func(i exportItem) bool { return i.Kind == "Node" && aliases[i.Metadata.Name] == "" })
	for i := range items {
		if items[i].Kind == "Node" {
			items[i].Metadata.Name = aliases[items[i].Metadata.Name]
			items[i].Metadata.UID = "node-" + checksum([]byte(items[i].Metadata.UID))[:32]
		}
	}
	data, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "List", "items": items}, json.Deterministic(true))
	if err != nil {
		return nil, empty, invalidList
	}
	review, err := reviewInventory(cluster, data, collected)
	if err != nil {
		return nil, empty, err
	}
	return data, review, nil
}

var invalidList = errors.New("expected complete, bounded native workload lists from one namespace with valid metadata and image references")

type runtimeSpec struct {
	Node      string            `json:"nodeName,omitempty"`
	Main      []exportContainer `json:"containers"`
	Init      []exportContainer `json:"initContainers,omitempty"`
	Ephemeral []exportContainer `json:"ephemeralContainers,omitempty"`
}

// Enforce the count before allocating an entry for every value in a
// malformed or oversized array.
type nativeEntries []jsontext.Value

func (entries *nativeEntries) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	if tok, err := d.ReadToken(); err != nil || tok.Kind() != '[' {
		return invalidList
	}
	*entries = nativeEntries{}
	for d.PeekKind() != ']' {
		if len(*entries) >= 2048 {
			return invalidList
		}
		val, err := d.ReadValue()
		if err != nil || len(val) > 1<<20 || val.Kind() != '{' {
			return invalidList
		}
		*entries = append(*entries, val.Clone())
	}
	_, err := d.ReadToken()
	return err
}

func (item *exportItem) redact(namespace string, aliases map[string]string) error {
	m := &item.Metadata
	if !uidFormat.MatchString(m.UID) || len(validation.IsDNS1123Subdomain(m.Name)) != 0 || len(m.Owners) > 16 {
		return invalidList
	}
	if m.Deleting != "" {
		t, err := time.Parse(time.RFC3339Nano, m.Deleting)
		if err != nil {
			return invalidList
		}
		m.Deleting = t.UTC().Format(time.RFC3339)
	}
	m.Owners = slices.DeleteFunc(m.Owners, func(ref exportRef) bool { return !ref.Controller })
	if len(m.Owners) > 1 {
		return invalidList
	}
	if len(m.Owners) == 1 && !controllerKind(m.Owners[0].Kind, m.Owners[0].APIVersion) {
		m.Owners = nil
	}
	for _, r := range m.Owners {
		if !uidFormat.MatchString(r.UID) || len(validation.IsDNS1123Subdomain(r.Name)) != 0 {
			return invalidList
		}
	}
	if item.Kind == "Node" && item.Version == "v1" && m.NS == "" {
		var n struct {
			Info struct {
				OS   string `json:"operatingSystem"`
				Arch string `json:"architecture"`
			} `json:"nodeInfo"`
		}
		if json.Unmarshal(item.Status, &n) != nil || len(validation.IsDNS1123Label(n.Info.OS)) != 0 || len(validation.IsDNS1123Label(n.Info.Arch)) != 0 {
			return invalidList
		}
		data, err := json.Marshal(n)
		if err != nil {
			return invalidList
		}
		item.Status, item.Spec, m.Owners = data, nil, nil
		return nil
	}
	if m.NS != namespace {
		return invalidList
	}
	if controllerKind(item.Kind, item.Version) {
		item.Spec, item.Status = nil, nil
		return nil
	}
	if item.Kind != "Pod" || item.Version != "v1" {
		return invalidList
	}
	var s runtimeSpec
	var status struct {
		Phase     string         `json:"phase"`
		Main      []exportStatus `json:"containerStatuses,omitempty"`
		Init      []exportStatus `json:"initContainerStatuses,omitempty"`
		Ephemeral []exportStatus `json:"ephemeralContainerStatuses,omitempty"`
	}
	if json.Unmarshal(item.Spec, &s) != nil || s.Node != "" && len(validation.IsDNS1123Subdomain(s.Node)) != 0 || len(item.Status) != 0 && json.Unmarshal(item.Status, &status) != nil {
		return invalidList
	}
	if s.Node != "" {
		alias := "n-" + checksum([]byte(s.Node))[:32]
		aliases[s.Node] = alias
		s.Node = alias
	}
	if !slices.Contains([]string{"", "Pending", "Running", "Succeeded", "Failed", "Unknown"}, status.Phase) {
		return invalidList
	}
	for _, group := range [][]exportContainer{s.Main, s.Init, s.Ephemeral} {
		for j, c := range group {
			var r RuntimeRow
			r.identify(c.Image, "")
			if c.Image == "" || len(c.Image) > 512 {
				return invalidList
			}
			// Omit mutable tags and opaque shorthand without inventing a registry.
			if r.Repository == "" {
				group[j].Image = "unresolved"
			} else if r.Declared == "" {
				group[j].Image = r.Repository
			}
		}
	}
	for _, group := range [][]exportStatus{status.Main, status.Init, status.Ephemeral} {
		for j, c := range group {
			if _, ok := pinnedImage(strings.TrimPrefix(c.ImageID, "docker-pullable://")); !ok {
				group[j].ImageID = ""
			}
			for key, v := range c.State {
				if v.Kind() != '{' || key != "running" && key != "terminated" && key != "waiting" {
					return invalidList
				}
				c.State[key] = jsontext.Value("{}")
			}
		}
	}
	spec, err := json.Marshal(s)
	if err != nil {
		return invalidList
	}
	state, err := json.Marshal(status, json.Deterministic(true))
	if err != nil {
		return invalidList
	}
	item.Spec, item.Status = spec, state
	return nil
}
