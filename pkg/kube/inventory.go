package kube

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"regexp"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	"k8s.io/apimachinery/pkg/util/validation"
)

// ExportInventory contains a redacted projection of an operator-supplied
// snapshot. A cluster alias is a grouping key, not an authenticated identity.
type ExportInventory struct {
	Cluster string       `json:"cluster"`
	SHA256  string       `json:"sha256"`
	Pods    int          `json:"pods"`
	Rows    []RuntimeRow `json:"rows"`
}

// Digest is limited to an explicit repository digest in the running
// container status. Never infer a runtime identity from the spec or tag.
type RuntimeRow struct {
	Namespace  string `json:"namespace"`
	Pod        string `json:"pod"`
	UID        string `json:"uid"`
	Owner      string `json:"owner,omitzero"`
	Container  string `json:"container"`
	Group      string `json:"group"`
	State      string `json:"state"`
	Ready      bool   `json:"ready"`
	Repository string `json:"repository,omitzero"`
	Digest     string `json:"digest,omitzero"`
	Declared   string `json:"declared,omitzero"`
	Platform   string `json:"platform,omitzero"`
	Conflict   bool   `json:"conflict,omitzero"`
}

type exportRef struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Controller bool   `json:"controller"`
}

type exportMeta struct {
	Name     string      `json:"name"`
	NS       string      `json:"namespace"`
	UID      string      `json:"uid"`
	Owners   []exportRef `json:"ownerReferences"`
	Deleting string      `json:"deletionTimestamp"`
}

type exportItem struct {
	Version  string         `json:"apiVersion"`
	Kind     string         `json:"kind"`
	Metadata exportMeta     `json:"metadata"`
	Spec     jsontext.Value `json:"spec"`
	Status   jsontext.Value `json:"status"`
}

type exportContainer struct {
	Name  string `json:"name"`
	Image string `json:"image"`
}

type exportStatus struct {
	Name    string                    `json:"name"`
	ImageID string                    `json:"imageID"`
	Ready   bool                      `json:"ready"`
	State   map[string]jsontext.Value `json:"state"`
}

var (
	badInventory = errors.New("expected one bounded, sanitized Pod or inventory list with unique names and pod UIDs")
	uidFormat    = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,128}$`)
)

func controllerKind(kind, version string) bool {
	switch kind {
	case "ReplicaSet", "Deployment", "StatefulSet", "DaemonSet":
		return version == "apps/v1"
	case "Job", "CronJob":
		return version == "batch/v1"
	}
	return false
}

// Follow only controller references whose UID, kind, version, namespace
// and name agree with an actual exported object. Never match by labels.
func (i exportItem) controller(index map[string]exportItem) string {
	var owner string
	for range 2 {
		var parent exportItem
		for _, ref := range i.Metadata.Owners {
			if !ref.Controller {
				continue
			}
			target := index[ref.UID]
			if parent.Kind != "" || !controllerKind(target.Kind, target.Version) || target.Kind != ref.Kind || target.Version != ref.APIVersion || target.Metadata.Name != ref.Name || target.Metadata.NS != i.Metadata.NS || target.Metadata.Deleting != "" {
				return owner
			}
			parent = target
		}
		if parent.Kind == "" {
			break
		}
		if i.Kind != "Pod" && !(i.Kind == "ReplicaSet" && parent.Kind == "Deployment" || i.Kind == "Job" && parent.Kind == "CronJob") {
			break
		}
		i = parent
		owner = i.Kind + "/" + i.Metadata.Name
	}
	return owner
}

func (row *RuntimeRow) identify(declared, runtimeID string) {
	repo, digest, pinned := strings.Cut(declared, "@")
	if pinned {
		if _, ok := pinnedImage(declared); ok {
			row.Declared = digest
		} else {
			row.Conflict = true
			return
		}
	} else {
		if _, err := name.NewTag(declared, name.WeakValidation); err != nil {
			return
		}
		if pos := strings.LastIndexByte(repo, ':'); pos > strings.LastIndexByte(repo, '/') {
			repo = repo[:pos]
		}
	}
	if _, ok := pinnedImage(repo + "@sha256:" + strings.Repeat("0", 64)); ok {
		row.Repository = repo
	}
	if row.State != "running" {
		return
	}
	ref := strings.TrimPrefix(runtimeID, "docker-pullable://")
	current, ok := pinnedImage(ref)
	if !ok {
		return
	}
	if current != row.Repository {
		row.Conflict = true
		return
	}
	_, row.Digest, _ = strings.Cut(ref, "@")
}

func (i exportItem) addRows(out *ExportInventory, index map[string]exportItem, nodes map[string]string) error {
	var spec struct {
		Node      string            `json:"nodeName"`
		Main      []exportContainer `json:"containers"`
		Init      []exportContainer `json:"initContainers"`
		Ephemeral []exportContainer `json:"ephemeralContainers"`
	}
	var status struct {
		Phase     string         `json:"phase"`
		Main      []exportStatus `json:"containerStatuses"`
		Init      []exportStatus `json:"initContainerStatuses"`
		Ephemeral []exportStatus `json:"ephemeralContainerStatuses"`
	}
	m := i.Metadata
	if !uidFormat.MatchString(m.UID) || json.Unmarshal(i.Spec, &spec) != nil || len(spec.Main) == 0 ||
		len(i.Status) > 0 && json.Unmarshal(i.Status, &status) != nil {
		return badInventory
	}
	out.Pods++
	seen := map[string]bool{}
	owner := i.controller(index)
	for _, group := range []struct {
		name       string
		containers []exportContainer
		statuses   []exportStatus
	}{
		{"regular", spec.Main, status.Main}, {"init", spec.Init, status.Init}, {"ephemeral", spec.Ephemeral, status.Ephemeral},
	} {
		byName := map[string]exportStatus{}
		for _, s := range group.statuses {
			if s.Name == "" || byName[s.Name].Name != "" || len(s.State) > 1 {
				return badInventory
			}
			byName[s.Name] = s
		}
		for _, c := range group.containers {
			if len(out.Rows) >= 1024 || len(validation.IsDNS1123Label(c.Name)) != 0 || seen[c.Name] || c.Image == "" || len(c.Image) > 512 {
				return badInventory
			}
			seen[c.Name] = true
			s := byName[c.Name]
			delete(byName, c.Name)
			row := RuntimeRow{Namespace: m.NS, Pod: m.Name, UID: m.UID, Owner: owner, Container: c.Name, Group: group.name, State: "unknown", Platform: nodes[spec.Node]}
			switch {
			case m.Deleting != "":
				row.State = "terminating"
			case s.State["terminated"].Kind() == '{':
				row.State = "terminated"
			case s.State["waiting"].Kind() == '{':
				row.State = "waiting"
			case status.Phase == "Running" && s.State["running"].Kind() == '{':
				row.State = "running"
				row.Ready = s.Ready
			}
			row.identify(c.Image, s.ImageID)
			out.Rows = append(out.Rows, row)
		}
		if len(byName) > 0 {
			return badInventory
		}
	}
	return nil
}

// ReviewInventory accepts one Kubernetes v1 Pod, PodList or mixed List.
// It never contacts a cluster and does not persist raw inputs.
func ReviewInventory(cluster string, raw []byte) (ExportInventory, error) {
	return reviewInventory(cluster, raw, false)
}

func reviewInventory(cluster string, raw []byte, collected bool) (ExportInventory, error) {
	var empty ExportInventory
	var list struct {
		Version string           `json:"apiVersion"`
		Kind    string           `json:"kind"`
		Items   []jsontext.Value `json:"items"`
	}
	if len(validation.IsDNS1123Label(cluster)) > 0 || len(raw) > 1<<20 || json.Unmarshal(raw, &list) != nil || list.Version != "v1" {
		return empty, badInventory
	}
	switch list.Kind {
	case "Pod":
		list.Items = []jsontext.Value{raw}
	case "PodList", "List":
	default:
		return empty, badInventory
	}
	if len(list.Items) > 2048 {
		return empty, badInventory
	}
	var pods []exportItem
	index := map[string]exportItem{}
	names := map[string]bool{}
	nodes := map[string]string{}
	for _, item := range list.Items {
		var obj exportItem
		if len(item) > 256<<10 || json.Unmarshal(item, &obj) != nil {
			return empty, badInventory
		}
		if list.Kind == "PodList" {
			if obj.Kind == "" {
				obj.Kind = "Pod"
			}
			if obj.Version == "" {
				obj.Version = "v1"
			}
			if obj.Kind != "Pod" {
				return empty, badInventory
			}
		}
		m := obj.Metadata
		if len(validation.IsDNS1123Subdomain(m.Name)) > 0 || len(m.Owners) > 16 {
			return empty, badInventory
		}
		if obj.Kind != "Node" && obj.Kind != "Namespace" && len(validation.IsDNS1123Label(m.NS)) > 0 {
			return empty, badInventory
		}
		key := obj.Kind + "/" + m.NS + "/" + m.Name
		if names[key] || m.UID != "" && (index[m.UID].Kind != "" || !uidFormat.MatchString(m.UID)) {
			return empty, badInventory
		}
		names[key] = true
		if m.UID != "" {
			index[m.UID] = obj
		}
		switch {
		case obj.Kind == "Pod" && obj.Version == "v1":
			pods = append(pods, obj)
		case obj.Kind == "Node" && obj.Version == "v1":
			var node struct {
				Info struct {
					OS   string `json:"operatingSystem"`
					Arch string `json:"architecture"`
				} `json:"nodeInfo"`
			}
			if m.NS != "" || json.Unmarshal(obj.Status, &node) != nil {
				return empty, badInventory
			}
			if m.Deleting == "" && m.UID != "" && len(validation.IsDNS1123Label(node.Info.OS)) == 0 && len(validation.IsDNS1123Label(node.Info.Arch)) == 0 {
				nodes[m.Name] = node.Info.OS + "/" + node.Info.Arch
			}
		case controllerKind(obj.Kind, obj.Version), obj.Kind == "Namespace" && obj.Version == "v1" && m.NS == "":
		default:
			return empty, badInventory
		}
	}
	if len(pods) == 0 && (!collected || list.Kind != "List" || list.Items == nil) {
		return empty, badInventory
	}
	out := ExportInventory{Cluster: cluster, SHA256: checksum(raw)}
	for _, pod := range pods {
		if err := pod.addRows(&out, index, nodes); err != nil {
			return empty, err
		}
	}
	return out, nil
}
