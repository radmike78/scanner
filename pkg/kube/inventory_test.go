package kube

import (
	"bytes"
	"encoding/json/v2"
	"strings"
	"testing"
)

const podExample = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"web-1","namespace":"public","uid":"pod-uid","ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"web-rs","uid":"rs-uid","controller":true}],"annotations":{"raw":"withheld"}},"spec":{"nodeName":"node","containers":[{"name":"api","image":"registry.example/team/web:1","env":[{"name":"TEST","value":"withheld"}]},{"name":"side","image":"` + firstImage + `"}],"initContainers":[{"name":"setup","image":"` + firstImage + `"}]},"status":{"phase":"Running","containerStatuses":[{"name":"side","state":{"waiting":{}},"imageID":"` + firstImage + `"},{"name":"api","ready":true,"state":{"running":{}},"imageID":"docker-pullable://` + firstImage + `"}],"initContainerStatuses":[{"name":"setup","state":{"terminated":{}},"imageID":"` + firstImage + `"}]}}`
const mixedInventory = `{"apiVersion":"v1","kind":"List","items":[` + podExample + `,{"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"web-rs","namespace":"public","uid":"rs-uid","ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"shop","uid":"dep","controller":true}]}},{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"shop","namespace":"public","uid":"dep"}},{"apiVersion":"v1","kind":"Node","metadata":{"name":"node","uid":"node-uid"},"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"amd64"}}}]}`

func TestInventoryControllerAndRuntimeIdentity(t *testing.T) {
	x, err := ReviewInventory("prod-west", []byte(mixedInventory))
	if err != nil || x.Pods != 1 || len(x.Rows) != 3 || x.SHA256 != checksum([]byte(mixedInventory)) {
		t.Fatal(x, err)
	}
	r := x.Rows[0]
	if !r.Ready || r.Platform != "linux/amd64" || r.Owner != "Deployment/shop" || r.Repository+"@"+r.Digest != firstImage || r.Declared != "" || r.Container != "api" {
		t.Fatal(r)
	}
	if x.Rows[1].State != "waiting" || x.Rows[2].State != "terminated" || x.Rows[1].Digest != "" || x.Rows[2].Digest != "" {
		t.Fatal("spec or non-running image was treated as observed")
	}
	raw, err := json.Marshal(x)
	if err != nil || bytes.Contains(raw, []byte("withheld")) {
		t.Fatal("private fields escaped")
	}
	for _, pair := range [][2]string{{"rs-uid", "different"}, {"namespace\":\"public", "namespace\":\"private"}} {
		got, e := ReviewInventory("lab", []byte(strings.Replace(mixedInventory, pair[0], pair[1], 1)))
		if e != nil || got.Rows[0].Owner != "" {
			t.Error("foreign owner matched", e)
		}
	}
}

func TestInventoryUnknownAndAmbiguous(t *testing.T) {
	for _, image := range []string{"docker://" + nextDigest, "containerd://" + nextDigest, nextDigest, "different.example/team/web@" + nextDigest, "registry.example/team/web:latest"} {
		doc := strings.Replace(podExample, "docker-pullable://"+firstImage, image, 1)
		out, e := ReviewInventory("lab", []byte(doc))
		if e != nil || out.Rows[0].Digest != "" || out.Rows[0].Platform != "" {
			t.Fatal(out, e)
		}
	}
	for _, doc := range []string{
		strings.Replace(podExample, "pod-uid", "", 1),
		strings.Replace(podExample, `"apiVersion":"v1"`, `"kind":"Secret","apiVersion":"v1"`, 1),
		strings.Replace(podExample, `"name":"api"`, `"name":"side"`, 1),
		strings.Replace(podExample, `"phase":"Running"`, `"phase":"Running","phase":"Pending"`, 1),
		strings.Replace(mixedInventory, "node-uid", "pod-uid", 1),
		strings.Replace(mixedInventory, `"kind":"Node"`, `"kind":"Secret"`, 1),
		strings.Repeat(" ", 1<<20) + podExample,
	} {
		if _, err := ReviewInventory("lab", []byte(doc)); err == nil || strings.Contains(err.Error(), "withheld") {
			t.Fatal("unsafe input accepted or reflected")
		}
	}
	if _, err := ReviewInventory("bad/cluster", []byte(podExample)); err == nil {
		t.Fatal("invalid alias")
	}
	list := `{"apiVersion":"v1","kind":"PodList","items":[` + strings.Replace(podExample, `"apiVersion":"v1","kind":"Pod",`, "", 1) + `]}`
	if x, e := ReviewInventory("lab", []byte(list)); e != nil || len(x.Rows) != 3 {
		t.Fatal(x, e)
	}
}
