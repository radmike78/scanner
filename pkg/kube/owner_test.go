package kube

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const ownerKustomization = `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - deployment.yaml
`
const valuesDocument = "image:\n  repository: registry.example/team/web\n  digest: sha256:" + oldDigestHex + "\nother: withheld\n"
const oldDigestHex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func editedOwner(t *testing.T, raw []byte, owner OwnerReview) []byte {
	t.Helper()
	e := owner.Edit
	if e.Source != checksum(raw) || owner.ReviewSHA == "" || string(raw[e.Offset:e.Offset+len(e.Before)]) != e.Before {
		t.Fatal("source not bound")
	}
	next := append(bytes.Clone(raw[:e.Offset]), e.After...)
	next = append(next, raw[e.Offset+len(e.Before):]...)
	if checksum(next) != e.Candidate {
		t.Fatal("candidate fingerprint")
	}
	return next
}
func TestOwnerReview(t *testing.T) {
	raw := []byte(strings.Replace(webTemplate, "- name: help\n        image: "+firstImage, "- name: help\n        image: other", 1))
	r, err := PreviewChange(raw, "web", nextDigest, false)
	if err != nil {
		t.Fatal(err)
	}
	next, err := RenderCandidate(raw, r)
	if err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string]string{"values.yaml": valuesDocument, "values.json": `{"image":"` + firstImage + `","sensitive":"withheld"}`, "kustomization.yaml": ownerKustomization} {
		src := []byte(doc)
		initial, e := PreviewOwner(raw, "deployment.yaml", name, src, nil, nil, r)
		if e != nil || initial.CandidateRender != "" || initial.RecoveryRender != "" {
			t.Fatal(name, e)
		}
		x, e := PreviewOwner(raw, "deployment.yaml", name, src, next, raw, r)
		if e != nil || x.CandidateRender != checksum(next) || x.RecoveryRender != checksum(raw) || x.Proposal != r.ProposalSHA256 || x.ReviewSHA == initial.ReviewSHA {
			t.Fatal(name, e)
		}
		data, e := json.Marshal(x)
		if e != nil || bytes.Contains(data, []byte("withheld")) {
			t.Fatal("private content escaped")
		}
		edited := editedOwner(t, src, x)
		if x.Tool == "Helm" && !bytes.Equal(edited, bytes.Replace(src, []byte("sha256:"+oldDigestHex), []byte(nextDigest), 1)) {
			t.Fatal("unrelated field changed")
		}
		for _, pair := range [][2][]byte{{raw, nil}, {next, next}, {nil, raw}, {next, bytes.Replace(raw, []byte("withheld"), []byte("changed"), 1)}, {bytes.Replace(next, []byte("readOnlyRootFilesystem"), []byte("removed"), 1), nil}} {
			if _, e := PreviewOwner(raw, "deployment.yaml", name, src, pair[0], pair[1], r); e == nil {
				t.Fatal("accepted drift", name)
			}
		}
	}
	for _, v := range []string{
		valuesDocument + "# sha256:" + oldDigestHex,
		strings.Replace(valuesDocument, "team/web", "elsewhere", 1),
		strings.Replace(valuesDocument, "  digest", "  tag: latest\n  digest", 1),
		valuesDocument + "image: " + firstImage,
		valuesDocument + "hook: '{{ .Values }}'",
		valuesDocument + "---\nsecond: true",
		valuesDocument + "unsafe: &alias [1,2]",
	} {
		if _, err := PreviewOwner(raw, "deployment.yaml", "values.yaml", []byte(v), nil, nil, r); err == nil {
			t.Fatal("unsafe values")
		}
	}
	for _, v := range []string{ownerKustomization + "  - other.yaml\n", ownerKustomization + "helmCharts: []\n", ownerKustomization + "patches: []\n", strings.Replace(ownerKustomization, "deployment.yaml", "../deployment.yaml", 1)} {
		if _, err := PreviewOwner(raw, "deployment.yaml", "kustomization.yaml", []byte(v), nil, nil, r); err == nil {
			t.Fatal("unsafe overlay")
		}
	}
	if _, err := PreviewOwner(append(raw, '\n'), "deployment.yaml", "values.yaml", []byte(valuesDocument), nil, nil, r); err == nil {
		t.Fatal("source drift")
	}
	dup := []byte(webTemplate)
	r, err = PreviewChange(dup, "web", nextDigest, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PreviewOwner(dup, "deployment.yaml", "values.yaml", []byte(valuesDocument), nil, nil, r); err == nil {
		t.Fatal("ambiguous image")
	}
}

// Run only the pinned binaries and static fixtures under developer control.
// Never use customer templates, plugins, arguments or credentials here.
func TestOwnerRenderers(t *testing.T) {
	for _, helm := range []bool{false, true} {
		name, env := "Kustomize", "KRINO_TEST_KUSTOMIZE"
		if helm {
			name, env = "Helm", "KRINO_TEST_HELM"
		}
		t.Run(name, func(t *testing.T) {
			if os.Getenv(env) != "1" {
				t.Skip("requires pinned renderer")
			}
			dir := t.TempDir()
			save := func(path string, data []byte) {
				if err := os.WriteFile(filepath.Join(dir, path), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			original := []byte(webTemplate)
			sourceName, source := "kustomization.yaml", []byte(ownerKustomization)
			if helm {
				sourceName, source = "values.yaml", []byte(valuesDocument)
				if err := os.Mkdir(filepath.Join(dir, "templates"), 0700); err != nil {
					t.Fatal(err)
				}
				save("Chart.yaml", []byte("apiVersion: v2\nname: web\nversion: 1.0.0\n"))
				template := strings.Replace(webTemplate, firstImage, "{{ .Values.image.repository }}@{{ .Values.image.digest }}", 1)
				save("templates/deployment.yaml", []byte(strings.Replace(template, firstImage, "unchanged", 1)))
			} else {
				save("deployment.yaml", original)
			}
			render := func(data []byte) []byte {
				save(sourceName, data)
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, "kustomize", "build", ".")
				if helm {
					cmd = exec.CommandContext(ctx, "helm", "template", "test", ".", "--namespace", "team", "--no-hooks")
				}
				cmd.Dir = dir
				cmd.Env = []string{"HOME=" + dir}
				result, err := cmd.Output()
				if err != nil {
					t.Fatal(err)
				}
				return result
			}
			base := render(source)
			if helm {
				original = base
			} else if !sameWorkload(original, base) {
				t.Fatal("baseline")
			}
			r, e := PreviewChange(original, "web", nextDigest, !helm)
			if e != nil {
				t.Fatal(e)
			}
			x, e := PreviewOwner(original, "deployment.yaml", sourceName, source, nil, nil, r)
			if e != nil {
				t.Fatal(e)
			}
			candidate := render(editedOwner(t, source, x))
			recovery := render(source)
			if _, e = PreviewOwner(original, "deployment.yaml", sourceName, source, candidate, recovery, r); e != nil {
				t.Fatal("renderer differs", e)
			}
		})
	}
}

func TestRenderBoundOwner(t *testing.T) {
	raw := []byte(strings.Replace(webTemplate, "- name: help\n        image: "+firstImage, "- name: help\n        image: other", 1))
	review, err := PreviewChange(raw, "web", nextDigest, false)
	if err != nil {
		t.Fatal(err)
	}
	next, err := RenderCandidate(raw, review)
	if err != nil {
		t.Fatal(err)
	}
	values := []byte("api:\n  web:\n    " + strings.ReplaceAll(valuesDocument, "\n", "\n    "))
	overlay := []byte(ownerKustomization + "  - policy.yaml\n")
	for file, data := range map[string][]byte{"values.yaml": values, "kustomization.yaml": overlay} {
		if _, err := PreviewOwner(raw, "deployment.yaml", file, data, next, nil, review); err == nil {
			t.Fatal("missing recovery render")
		}
		if _, err := PreviewOwner(raw, "deployment.yaml", file, data, next, raw, review); err != nil {
			t.Fatal(file, err)
		}
	}
	for _, v := range []string{"  - ../policy.yaml\n", "  - deployment.yaml\n", "  - https://example.invalid/remote.yaml\n"} {
		if _, err := PreviewOwner(raw, "deployment.yaml", "kustomization.yaml", []byte(ownerKustomization+v), next, raw, review); err == nil {
			t.Fatal("accepted ambiguous resource", v)
		}
	}
}
