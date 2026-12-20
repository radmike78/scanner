package collect

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json/v2"
	"io"
	"os"
	"sort"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/radmike78/scanner/pkg/asset"
)

// layer builds an in-memory layer from a path→contents map, so layer stacking
// can be tested without a registry.
func layer(t *testing.T, files map[string]string) v1.Layer {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(b)), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestALaterLayerReplacesAnEarlierFile(t *testing.T) {
	files, err := flatten([]v1.Layer{
		layer(t, map[string]string{"var/lib/dpkg/status": "Package: old\nStatus: install ok installed\nVersion: 1.0\n"}),
		layer(t, map[string]string{"var/lib/dpkg/status": "Package: new\nStatus: install ok installed\nVersion: 2.0\n"}),
	}, DefaultMaxLayerBytes)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(files["var/lib/dpkg/status"]); !bytes.Contains([]byte(got), []byte("new")) {
		t.Fatalf("flattened status = %q, want the later layer to win", got)
	}
}

func TestWhiteoutsDeleteFilesTheRuntimeWouldNotSee(t *testing.T) {
	files, err := flatten([]v1.Layer{
		layer(t, map[string]string{"app/package-lock.json": `{"lockfileVersion":3,"packages":{}}`}),
		layer(t, map[string]string{"app/.wh.package-lock.json": ""}),
	}, DefaultMaxLayerBytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files["app/package-lock.json"]; ok {
		t.Fatal("a whiteout-deleted file survived: the scan would report packages that are not in the image")
	}
}

func TestOpaqueWhiteoutsClearADirectory(t *testing.T) {
	files, err := flatten([]v1.Layer{
		layer(t, map[string]string{
			"app/package-lock.json":   `{"lockfileVersion":3,"packages":{}}`,
			"other/package-lock.json": `{"lockfileVersion":3,"packages":{}}`,
		}),
		layer(t, map[string]string{"app/.wh..wh..opq": ""}),
	}, DefaultMaxLayerBytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files["app/package-lock.json"]; ok {
		t.Fatal("an opaque whiteout did not clear its directory")
	}
	if _, ok := files["other/package-lock.json"]; !ok {
		t.Fatal("an opaque whiteout cleared a directory it does not cover")
	}
}

func TestOnlyInterestingFilesAreKept(t *testing.T) {
	files, err := flatten([]v1.Layer{
		layer(t, map[string]string{
			"var/lib/dpkg/status": "Package: x\nStatus: install ok installed\nVersion: 1\n",
			"usr/bin/huge-binary": "not read into memory",
			"etc/hostname":        "ignored",
		}),
	}, DefaultMaxLayerBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 {
		t.Fatalf("kept %d files, want only the package database: walking an image must stay bounded", len(files))
	}
}

// An rpm database that cannot be read is a gap, not an empty image.
func TestAnUnreadableRpmDatabaseIsAGap(t *testing.T) {
	files, err := flatten([]v1.Layer{layer(t, map[string]string{
		"etc/os-release":                   "ID=\"sles\"\nVERSION_ID=\"15.6\"\n",
		"usr/lib/sysimage/rpm/Packages.db": "x",
	})}, DefaultMaxLayerBytes)
	if err != nil {
		t.Fatal(err)
	}
	a := &asset.Asset{}
	if err := inventory(a, files); err != nil {
		t.Fatal(err)
	}
	if !a.Partial || len(a.Gaps) != 1 || !strings.Contains(a.Gaps[0], "rpm database") {
		t.Errorf("gaps = %v", a.Gaps)
	}
}

// An image that names its distribution but yields no OS packages was not
// fully read, whatever the reason.
func TestADistroWithNoReadablePackagesIsAGap(t *testing.T) {
	files, err := flatten([]v1.Layer{layer(t, map[string]string{
		"etc/os-release": "ID=photon\nVERSION_ID=5.0\n",
	})}, DefaultMaxLayerBytes)
	if err != nil {
		t.Fatal(err)
	}
	a := &asset.Asset{}
	if err := inventory(a, files); err != nil {
		t.Fatal(err)
	}
	if !a.Partial || len(a.Gaps) != 1 || !strings.Contains(a.Gaps[0], "identifies itself as photon 5.0") {
		t.Errorf("gaps = %v", a.Gaps)
	}
}

// The rpm database is read wherever rpm keeps it, and the Red Hat content
// sets of every layer are kept: a layered image's own buildinfo replaces
// the base image's, which recorded where the base packages came from.
func TestRpmInventoryAndContentSets(t *testing.T) {
	db, _ := os.ReadFile("../rpmdb/testdata/wal/rpmdb.sqlite")
	wal, _ := os.ReadFile("../rpmdb/testdata/wal/rpmdb.sqlite-wal")
	base := layer(t, map[string]string{
		"etc/os-release":                   "ID=\"rhel\"\nVERSION_ID=\"9.4\"\n",
		"root/buildinfo/content-sets.json": `{"content_sets":["rhel-9-for-x86_64-baseos-rpms"]}`,
		"var/lib/rpm/rpmdb.sqlite":         string(db),
		"var/lib/rpm/rpmdb.sqlite-wal":     string(wal),
		"var/lib/rpm/Basenames":            "an index, not read",
	})
	top := layer(t, map[string]string{
		"root/buildinfo/content-sets.json":                `{"content_sets":["rhocp-4.16-for-rhel-9-x86_64-rpms"]}`,
		"root/buildinfo/content_manifests/app-1.0-1.json": `{"metadata":{},"content_sets":["rhel-9-for-x86_64-appstream-rpms"]}`,
	})
	v, err := walk([]v1.Layer{base, top}, DefaultMaxLayerBytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := v.files["var/lib/rpm/Basenames"]; ok {
		t.Error("rpm index files should not be read")
	}
	a := &asset.Asset{}
	for cs := range v.contentSets {
		a.Platform.ContentSets = append(a.Platform.ContentSets, cs)
	}
	sort.Strings(a.Platform.ContentSets)
	if err := inventory(a, v.files); err != nil {
		t.Fatal(err)
	}
	if a.Partial {
		t.Fatalf("gaps: %v", a.Gaps)
	}
	if got := strings.Join(a.Platform.ContentSets, " "); got != "rhel-9-for-x86_64-appstream-rpms rhel-9-for-x86_64-baseos-rpms rhocp-4.16-for-rhel-9-x86_64-rpms" {
		t.Errorf("content sets %s", got)
	}
	var ssl asset.Package
	for _, p := range a.Packages {
		if p.Name == "openssl-libs" {
			ssl = p
		}
	}
	if len(a.Packages) != 4 || ssl.Version != "1:3.0.7-27.el9" || ssl.SourceName != "openssl-libs" || ssl.SourceVersion != "1:3.0.7-27.el9" ||
		ssl.PURL != "pkg:rpm/redhat/openssl-libs@3.0.7-27.el9?arch=x86_64&epoch=1" || ssl.Locations[0] != "var/lib/rpm" {
		t.Errorf("%d packages; openssl-libs = %+v", len(a.Packages), ssl)
	}
}

// A Python library the distribution installed is the distribution's to fix;
// one installed with pip is not.
func TestOSOwnedLanguagePackagesAreMarked(t *testing.T) {
	files, err := flatten([]v1.Layer{layer(t, map[string]string{
		"etc/os-release":                         "ID=debian\nVERSION_ID=\"12\"\n",
		"var/lib/dpkg/status":                    "Package: python3-urllib3\nStatus: install ok installed\nVersion: 1.26.12-1\n\n",
		"var/lib/dpkg/info/python3-urllib3.list": "/.\n/usr/lib/python3/dist-packages/urllib3-1.26.12.egg-info\n/usr/lib/python3/dist-packages/urllib3-1.26.12.egg-info/PKG-INFO\n",
		"usr/lib/python3/dist-packages/urllib3-1.26.12.egg-info/PKG-INFO":           "Metadata-Version: 2.1\nName: urllib3\nVersion: 1.26.12\n",
		"usr/local/lib/python3.11/dist-packages/requests-2.25.1.dist-info/METADATA": "Metadata-Version: 2.1\nName: requests\nVersion: 2.25.1\n",
	})}, DefaultMaxLayerBytes)
	if err != nil {
		t.Fatal(err)
	}
	a := &asset.Asset{}
	if err := inventory(a, files); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, p := range a.Packages {
		got[p.Name] = p.ManagedBy
	}
	if got["urllib3"] != "deb:python3-urllib3" || got["requests"] != "" {
		t.Errorf("managed by: %v", got)
	}
}

// The fullest rpm database wins, and an empty one is not a clean image.
func TestTheFullestRpmDatabaseIsUsed(t *testing.T) {
	db, _ := os.ReadFile("../rpmdb/testdata/wal/rpmdb.sqlite")
	wal, _ := os.ReadFile("../rpmdb/testdata/wal/rpmdb.sqlite-wal")
	files, err := flatten([]v1.Layer{layer(t, map[string]string{
		"etc/os-release":                    "ID=\"ol\"\nVERSION_ID=\"9.9\"\n",
		"usr/lib/sysimage/rpm/rpmdb.sqlite": string(db), // without its log: 2 packages
		"var/lib/rpm/rpmdb.sqlite":          string(db),
		"var/lib/rpm/rpmdb.sqlite-wal":      string(wal), // with it: 4
	})}, DefaultMaxLayerBytes)
	if err != nil {
		t.Fatal(err)
	}
	a := &asset.Asset{}
	if err := inventory(a, files); err != nil {
		t.Fatal(err)
	}
	if len(a.Packages) != 4 || a.Packages[0].Locations[0] != "var/lib/rpm" || a.Partial {
		t.Fatalf("%d packages from %v, gaps %v", len(a.Packages), a.Packages[0].Locations, a.Gaps)
	}

	// A database with nothing in it: reported, not taken as an empty image.
	empty := &asset.Asset{}
	files2, _ := flatten([]v1.Layer{layer(t, map[string]string{
		"etc/os-release":                   "ID=\"ol\"\nVERSION_ID=\"9.9\"\n",
		"usr/lib/sysimage/rpm/Packages.db": "RpmP\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00" + strings.Repeat("\x00", 4080),
	})}, DefaultMaxLayerBytes)
	if err := inventory(empty, files2); err != nil {
		t.Fatal(err)
	}
	if !empty.Partial || len(empty.Gaps) == 0 {
		t.Fatalf("empty database read as a clean image: %v", empty.Gaps)
	}
}

func TestRepeatInventoryOrder(t *testing.T) {
	files := map[string][]byte{
		"z/python.dist-info/METADATA": []byte("Name: example\nVersion: 1.1\n"),
		"a/python.dist-info/METADATA": []byte("Name: example\nVersion: 1.1\n"),
		"x/package-lock.json":         []byte(`{"packages":{"node_modules/z":{"version":"1"},"node_modules/a":{"version":"2"}}}`),
		"y/package-lock.json":         []byte(`{"dependencies":{"z":{"version":"3"},"a":{"version":"4"}}}`),
	}
	var first []byte
	for i := 0; i < 128; i++ {
		var a asset.Asset
		if err := inventory(&a, files); err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(a.Packages, json.Deterministic(true))
		if err != nil || len(a.Packages) != 6 {
			t.Fatal(err, string(b))
		}
		if i == 0 {
			first = b
		}
		if !bytes.Equal(first, b) {
			t.Fatal("same inputs produced different inventory")
		}
	}
}
