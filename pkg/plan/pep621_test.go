package plan

import (
	"bytes"
	"maps"
	"strings"
	"testing"
)

func TestPEP621(t *testing.T) {
	base := []byte("[build-system]\nrequires=['setuptools']\n[project]\nname='billing'\nversion='1.0.0'\nrequires-python='>=3.11'\ndescription='Fees #1 £'\ndependencies = [\n 'Py_App==1.0.0', # primary\n \"network==3.12\",\n]\n")
	hash := " --hash=sha256:" + strings.Repeat("a", 64) + "\n"
	lock := []byte("codec==1.1.0" + hash + "network==3.12" + hash + "py-app==1.0.0" + hash)
	files := map[string][]byte{"pyproject.toml": base, "requirements.lock": lock, "constraints.txt": []byte("codec==1.1.0\npy-app==1.0.0\n")}
	targets := map[string][2]string{"codec": {"1.1.0", "1.1.1"}, "py-app": {"1.0.0", "1.2.13"}}
	p, out, err := CoordinatePEP621(files, targets)
	if err != nil || p.Compared != 3 || len(p.Files) != 2 || p.Inputs["requirements.lock"] != fingerprint(lock) || len(p.Transitive) != 1 || p.Transitive["codec"] != targets["codec"] {
		t.Fatal(p, err)
	}
	if len(out) != 2 || string(out["constraints.txt"]) != "codec==1.1.1\npy-app==1.2.13\n" || !bytes.Equal(out["pyproject.toml"], bytes.Replace(base, []byte("Py_App==1.0.0"), []byte("Py_App==1.2.13"), 1)) {
		t.Fatal("unexpected edit")
	}
	for _, row := range p.Files {
		replay := row.SourceInput.Combine(files[row.Name], row.Edits)
		if replay == nil || replay.Candidate != fingerprint(out[row.Name]) {
			t.Fatal("cannot replay edit")
		}
	}
	for _, bad := range []map[string][]byte{
		{"pyproject.toml": bytes.Replace(base, []byte("Py_App=="), []byte("py-app>="), 1)},
		{"pyproject.toml": bytes.Replace(base, []byte("network==3.12"), []byte("py-app==1.0.0"), 1)},
		{"pyproject.toml": bytes.Replace(base, []byte("[project]"), []byte("[project]\ndynamic=['dependencies']"), 1)},
		{"pyproject.toml": append(bytes.Clone(base), []byte("[project.optional-dependencies]\na=['b']\n")...)},
		{"pyproject.toml": append(bytes.Clone(base), []byte("dependencies=[]\n")...)},
		{"pyproject.toml": bytes.Replace(base, []byte("1.0.0',"), []byte("1.0.0'"), 1)},
		{"pyproject.toml": bytes.Replace(base, []byte("1.0.0',"), []byte("1.0.0; python_version'"), 1)},
		{"requirements.lock": bytes.Replace(lock, []byte("3.12"), []byte("3.13"), 1)},
		{"requirements.lock": bytes.Replace(lock, []byte("sha256:"), []byte("sha256:0"), 1)},
		{"requirements.lock": append(bytes.Clone(lock), lock...)},
		{"constraints.txt": []byte("codec==1.1.9\n")},
		{"constraints.txt": []byte("--index-url invalid\n")},
		{"constraints.txt": []byte("unknown==1.1.9\n")},
	} {
		inputs := maps.Clone(files)
		maps.Copy(inputs, bad)
		if q, res, e := CoordinatePEP621(inputs, targets); e == nil || q != nil || res != nil {
			t.Fatal("accepted invalid source", bad)
		}
	}
	delete(files, "constraints.txt")
	delete(targets, "py-app")
	if q, res, e := CoordinatePEP621(files, targets); e != nil || len(q.Files) != 0 || len(q.Transitive) != 1 || !bytes.Equal(res["pyproject.toml"], base) {
		t.Fatal("lock-only request", e)
	}
	for _, bad := range []map[string][2]string{nil, {"codec": {"1.1.0", "1.0.0"}}, {"codec": {"1.1.2", "1.1.3"}}, {"Py_App": {"1.0.0", "1.0.1"}}, {"absent": {"1.0.0", "1.0.1"}}} {
		if q, res, e := CoordinatePEP621(files, bad); e == nil || q != nil || res != nil {
			t.Fatal("accepted invalid targets", bad)
		}
	}
}

func TestLockedRequirements(t *testing.T) {
	hash := " --hash=sha256:" + strings.Repeat("c", 64) + "\n"
	targets := map[string][2]string{"api": {"1.2.0", "1.3.0"}, "tls": {"2.3.0", "2.4.0"}}
	for _, name := range []string{"requirements.txt", "requirements.lock"} {
		files := map[string][]byte{"requirements.in": []byte("api==1.2.0\n"), name: []byte("api==1.2.0" + hash + "tls==2.3.0" + hash), "constraints.txt": []byte("tls==2.3.0\n")}
		p, out, err := CoordinateLockedPython(files, targets)
		if err != nil || string(out["requirements.in"]) != "api==1.3.0\n" || string(out["constraints.txt"]) != "tls==2.4.0\n" || out[name] != nil || p.Compared != 2 || len(p.Transitive) != 1 || p.Transitive["tls"] != targets["tls"] {
			t.Fatal(p, out, err)
		}
		for _, bad := range []string{"api==1.2.0\n-r other.txt\n", "api==1.1.0\n", "api==1.2.0\napi==1.2.0\n", "api==1.2.0"} {
			changed := maps.Clone(files)
			changed["requirements.in"] = []byte(bad)
			if _, _, err := CoordinateLockedPython(changed, targets); err == nil {
				t.Fatal("unsupported direct pins")
			}
		}
		files["requirements.txt"] = files[name]
		files["requirements.lock"] = files[name]
		if _, _, err := CoordinateLockedPython(files, targets); err == nil {
			t.Fatal("ambiguous lock")
		}
	}
}

func TestReviewedDirectRows(t *testing.T) {
	hash := " --hash=sha256:" + strings.Repeat("b", 64) + "\n"
	raw := "# preserve pins\n  tls==2.3.0  # tls==2.3.0\n\napi==1.2.0\n"
	files := map[string][]byte{"requirements.in": []byte(raw), "requirements.lock": []byte("api==1.2.0" + hash + "tls==2.3.0" + hash)}
	p, out, err := CoordinateLockedPython(files, map[string][2]string{"tls": {"2.3.0", "2.4.0"}})
	if err != nil || string(out["requirements.in"]) != strings.Replace(raw, "2.3.0", "2.4.0", 1) || len(p.Transitive) != 0 {
		t.Fatal("user layout", err)
	}
	for _, bad := range []string{"# empty\n", "a==1.0 #\\\n", "a==1.0#bad\n", "a==1.0\n a==1.0\n", "-e .\n", "-i x\n", "a==1.0 # \x00\n", "a==1.0 # \u00e9\n"} {
		if directRows([]byte(bad)) != nil {
			t.Fatal("unsupported direct row")
		}
	}
}

func TestLockedPythonIntervals(t *testing.T) {
	hash := " --hash=sha256:" + strings.Repeat("b", 64) + "\n"
	lock := "api==1.3.0" + hash + "codec==1.3.0" + hash + "tls==2.4" + hash
	targets := map[string][2]string{"api": {"1.3.0", "1.4.1"}, "codec": {"1.3.0", "1.4.1"}}
	for manifest, text := range map[string]string{
		"requirements.in": "  api>=1.0,<2  # api>=1.0,<2\ntls>=2.4.0,<3\n",
		"pyproject.toml":  "[project]\nname='shop'\nversion='1'\ndescription='£'\ndependencies=['Api>=1.0,<2', 'tls>=2.4.0,<3']\n",
	} {
		files := map[string][]byte{manifest: []byte(text), "requirements.lock": []byte(lock),
			"constraints.txt": []byte("api>=1.2,<1.5\ncodec>=1.1.1,<2\n")}
		p, out, err := CoordinateLockedPython(files, targets)
		if err != nil || len(p.Files) != 2 || len(p.Transitive) != 1 || p.Transitive["codec"] != targets["codec"] ||
			p.Compared != 3 || p.Files[0].Edits[0].Before != "1.0" || string(out[manifest]) != strings.Replace(text, "1.0", "1.4.1", 1) ||
			string(out["constraints.txt"]) != "api>=1.4.1,<1.5\ncodec>=1.4.1,<2\n" || out["requirements.lock"] != nil {
			t.Fatal(manifest, p, out, err)
		}
		for _, bad := range []string{">=1.4,<2", ">=1.0,<1.4.1", ">=1.0,<1.3", ">=1.0", ">=01.0,<2", ">=1.0,<2.*",
			">=1.0,<=2", ">=1.0,<2,!=1.3.0", ">=1.0,<2;extra", ">=1.0, <2", ">=1.0,<2 @ url"} {
			changed := maps.Clone(files)
			changed[manifest] = []byte(strings.Replace(text, ">=1.0,<2", bad, 1))
			if _, _, err := CoordinateLockedPython(changed, targets); err == nil {
				t.Fatal("accepted unsupported direct interval", bad)
			}
		}
		for name, bad := range map[string]string{
			"constraints.txt":   "codec>=1.0,<1.4.1\n",
			"requirements.lock": strings.Replace(lock, "==1.3.0", ">=1.0,<2", 1),
			manifest:            strings.Replace(text, ">=2.4.0,<3", ">=2.0,<2.4.0", 1),
		} {
			changed := maps.Clone(files)
			changed[name] = []byte(bad)
			if _, _, err := CoordinateLockedPython(changed, targets); err == nil {
				t.Fatal("accepted invalid bounds or lock", name)
			}
		}
	}
}
