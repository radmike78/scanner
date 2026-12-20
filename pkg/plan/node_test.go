package plan

import (
	"bytes"
	"encoding/base64"
	"encoding/json/v2"
	"testing"
)

func nodeDemo() (map[string][]byte, map[string][2]string) {
	integrity := "sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64))
	lock := `{"lockfileVersion":3,"packages":{
		"":{"name":"shop","version":"1.0.0","workspaces":["packages/api"],"dependencies":{"client":"1.0.0"}},
		"node_modules/api":{"link":true,"resolved":"packages/api"},
		"packages/api":{"version":"1.0.0","dependencies":{"client":"1.0.0"}},
		"node_modules/client":{"version":"1.0.0","resolved":"https://registry.npmjs.org/client/-/client-1.0.0.tgz","integrity":"` + integrity + `","dependencies":{"codec":"^1.0.0"}},
		"node_modules/codec":{"version":"1.0.0","resolved":"https://registry.npmjs.org/codec/-/codec-1.0.0.tgz","integrity":"` + integrity + `"}
	}}`
	return map[string][]byte{
		"package.json":              []byte(`{"name":"shop","version":"1.0.0","workspaces":["packages/api"],"dependencies":{"client":"1.0.0"}}`),
		"packages/api/package.json": []byte(`{"name":"api","version":"1.0.0","dependencies":{"client":"1.0.0"}}`),
		"package-lock.json":         []byte(lock),
	}, map[string][2]string{"client": {"1.0.0", "1.0.1"}, "codec": {"1.0.0", "1.1.0"}}
}

func TestNodeWorkspaces(t *testing.T) {
	sources, targets := nodeDemo()
	p, files, err := CoordinateNode(sources, targets)
	if err != nil || len(p.Files) != 2 || p.Transitive["codec"] != targets["codec"] || p.Direct["client"] != targets["client"] {
		t.Fatal(err, p)
	}
	for _, f := range p.Files {
		if fingerprint(files[f.Name]) != f.Candidate || fingerprint(sources[f.Name]) != f.SHA256 || !bytes.Contains(files[f.Name], []byte("1.0.1")) {
			t.Fatal(f)
		}
	}
	replay, _, err := CoordinateNode(sources, targets)
	b, _ := json.Marshal(p, json.Deterministic(true))
	b2, _ := json.Marshal(replay, json.Deterministic(true))
	if err != nil || !bytes.Equal(b, b2) {
		t.Fatal("unstable replay")
	}
	delete(targets, "client")
	if n, _, err := CoordinateNode(sources, targets); err != nil || len(n.Files) != 0 || n.Transitive["codec"] != targets["codec"] {
		t.Fatal(err, n)
	}
}

func TestNodeHold(t *testing.T) {
	for _, bad := range [][2]string{
		{"^1.0.0", "1.0.0"}, {"^1.0.0", "file:../../codec"}, {"^1.0.0", "git://localhost/codec"},
		{"sha512-", "sha1-"}, {"registry.npmjs.org", "user:password@example.org"}, {"node_modules/codec", "unused"},
		{"\"codec\":", "\"missing\":"}, {"packages/api", "../../api"}, {"\"link\":true", "\"link\":false"},
		{"\"name\":\"shop\"", "\"name\":\"shop\",\"name\":\"shop\""}, {"lockfileVersion\":3", "lockfileVersion\":2"},
		{"\"client\":\"1.0.0\"", "\"client\":\"1.0.1\""},
	} {
		sources, targets := nodeDemo()
		delete(targets, "client")
		sources["package-lock.json"] = bytes.Replace(sources["package-lock.json"], []byte(bad[0]), []byte(bad[1]), 1)
		if p, files, err := CoordinateNode(sources, targets); err == nil || p != nil || files != nil {
			t.Fatal("accepted", bad)
		}
	}
}

func TestNodeWorkspacePattern(t *testing.T) {
	sources, targets := nodeDemo()
	change := func(name string) {
		sources[name] = bytes.Replace(sources[name], []byte(`["packages/api"]`), []byte(`["packages/*"]`), 1)
	}
	change("package.json")
	if _, _, err := CoordinateNode(sources, targets); err == nil {
		t.Fatal("accepted a different lock pattern")
	}
	change("package-lock.json")
	p, _, err := CoordinateNode(sources, targets)
	if err != nil || len(p.Workspaces) != 1 || p.Workspaces[0] != "packages/api" {
		t.Fatal(err)
	}
	sources["packages/extra/package.json"] = sources["packages/api/package.json"]
	if _, _, err := CoordinateNode(sources, targets); err == nil {
		t.Fatal("accepted extra workspace")
	}
	delete(sources, "packages/extra/package.json")
	delete(sources, "packages/api/package.json")
	if _, _, err := CoordinateNode(sources, targets); err == nil {
		t.Fatal("accepted missing workspace")
	}
}
