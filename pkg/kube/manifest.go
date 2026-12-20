package kube

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	yaml "sigs.k8s.io/yaml/goyaml.v2"
)

var invalidManifest = errors.New("provide one supported Kubernetes workload as unambiguous JSON or YAML up to 256 KiB")

// Reject YAML anchors, aliases and merges before expansion. Render templates
// and overlays to a single object first. Errors never echo the uploaded data.
var yamlReferences = regexp.MustCompile(`(^|[\s,\[{])([&*!]|<<:)`)

// Manifest parses a single declarative workload for offline review. Unlike a
// cluster export, the input must specify a supported API version and kind.
func Manifest(raw []byte) (map[string]any, error) {
	obj, err := decodeDocument(raw)
	if err != nil {
		return nil, err
	}
	if _, err := PodTemplate(obj); err != nil {
		return nil, err
	}
	return obj, nil
}

// decodeDocument gives rendered workloads and source files identical
// duplicate-key, ambiguous YAML and size checks. Each caller limits its schema.
func decodeDocument(raw []byte) (map[string]any, error) {
	if len(raw) > 256<<10 || !utf8.Valid(raw) {
		return nil, invalidManifest
	}
	src := bytes.TrimSpace(raw)
	if len(src) == 0 {
		return nil, invalidManifest
	}
	if src[0] != '{' {
		if yamlReferences.Match(src) {
			return nil, invalidManifest
		}
		decoder := yaml.NewDecoder(bytes.NewReader(src))
		decoder.SetStrict(true)
		var doc, extra any
		if decoder.Decode(&doc) != nil || decoder.Decode(&extra) != io.EOF {
			return nil, invalidManifest
		}
		obj, err := stringKeys(doc, 0)
		if err != nil {
			return nil, invalidManifest
		}
		src, err = json.Marshal(obj)
		if err != nil {
			return nil, invalidManifest
		}
	}
	if len(src) > 1<<20 || !jsontext.Value(src).IsValid() {
		return nil, invalidManifest
	}
	decoder := json.NewDecoder(bytes.NewReader(src))
	decoder.UseNumber()
	var obj map[string]any
	if decoder.Decode(&obj) != nil || obj == nil {
		return nil, invalidManifest
	}
	return obj, nil
}

// Prevent distinct YAML keys from collapsing to the same JSON field.
func stringKeys(value any, depth int) (any, error) {
	if depth > 64 {
		return nil, invalidManifest
	}
	switch v := value.(type) {
	case map[any]any:
		out := make(map[string]any, len(v))
		for k, child := range v {
			key, ok := k.(string)
			if !ok {
				return nil, invalidManifest
			}
			entry, err := stringKeys(child, depth+1)
			if err != nil {
				return nil, err
			}
			out[key] = entry
		}
		return out, nil
	case []any:
		for i, child := range v {
			entry, err := stringKeys(child, depth+1)
			if err != nil {
				return nil, err
			}
			v[i] = entry
		}
	}
	return value, nil
}

func templatePath(obj map[string]any) string {
	kind, _ := obj["kind"].(string)
	version, _ := obj["apiVersion"].(string)
	if strings.Contains(kind, "/") {
		return ""
	}
	switch version + "/" + kind {
	case "v1/Pod":
		return "/spec"
	case "apps/v1/Deployment", "apps/v1/StatefulSet", "apps/v1/DaemonSet", "apps/v1/ReplicaSet", "batch/v1/Job":
		return "/spec/template/spec"
	case "batch/v1/CronJob":
		return "/spec/jobTemplate/spec/template/spec"
	default:
		return ""
	}
}

// PodTemplate locates the pod specification without mixing controller and
// pod metadata. It returns a view into the supplied map.
func PodTemplate(obj map[string]any) (map[string]any, error) {
	path := templatePath(obj)
	if path == "" {
		return nil, invalidManifest
	}
	for key := range strings.SplitSeq(path[1:], "/") {
		obj, _ = obj[key].(map[string]any)
	}
	containers, _ := obj["containers"].([]any)
	if len(containers) == 0 || len(containers) > 128 {
		return nil, invalidManifest
	}
	return obj, nil
}
