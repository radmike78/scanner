package kube

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

func TestRuntimeListRedactsAndReplays(t *testing.T) {
	raw := strings.NewReplacer(`"waiting":{}`, `"waiting":{"message":"withheld"}`, `"uid":"dep"}`, `"uid":"dep","labels":{"safe":"withheld"}}`, `"nodeInfo":{`, `"addresses":[{"address":"withheld"}],"nodeInfo":{`).Replace(mixedInventory)
	data, view, err := RuntimeList("west", "public", [][]byte{[]byte(raw)})
	if err != nil {
		t.Fatal(err)
	}
	expect, err := ReviewInventory("west", []byte(mixedInventory))
	if err != nil || !reflect.DeepEqual(expect.Rows, view.Rows) {
		t.Fatalf("review differs: %v %v %v", err, view.Rows, expect.Rows)
	}
	for _, x := range []string{"withheld", "addresses", "node-uid", `"node"`, "web:1"} {
		if bytes.Contains(data, []byte(x)) {
			t.Fatal("unexpected data", x)
		}
	}
	second, _, err := RuntimeList("west", "public", [][]byte{[]byte(raw)})
	if err != nil || !bytes.Equal(second, data) {
		t.Fatal("export is not reproducible")
	}
}

func TestRuntimeTypedLists(t *testing.T) {
	pod := strings.Replace(podExample, `"apiVersion":"v1","kind":"Pod",`, "", 1)
	list := `{"apiVersion":"v1","kind":"PodList","items":[` + pod + `]}`
	rs := `{"apiVersion":"apps/v1","kind":"ReplicaSetList","items":[{"metadata":{"name":"web-rs","namespace":"public","uid":"rs-uid"},"spec":{"withheld":true}}]}`
	data, view, err := RuntimeList("west", "public", [][]byte{[]byte(list), []byte(rs)})
	if err != nil || view.Rows[0].Owner != "ReplicaSet/web-rs" || bytes.Contains(data, []byte("withheld")) {
		t.Fatal(view, err)
	}
	for _, x := range []string{
		strings.Replace(list, "public", "other", 1),
		strings.Replace(list, `"items":[`, `"items":[`+strings.Repeat("{},", 2048), 1),
		strings.Replace(list, `"items":[`, `"items":[null,`, 1),
		strings.Replace(list, `"items":`, `"metadata":{"continue":"withheld"},"items":`, 1),
		strings.Replace(list, "PodList", "SecretList", 1),
		strings.Replace(list, "running", "invalid", 1),
		strings.Replace(list, `"name":"api"`, `"name":"api","name":"other"`, 1),
		strings.Replace(list, `"uid":"pod-uid"`, `"uid":""`, 1),
		strings.Replace(list, `"items":[{`, `"items":[{"kind":"Secret",`, 1),
	} {
		b, _, err := RuntimeList("west", "public", [][]byte{[]byte(x)})
		if err == nil || len(b) > 0 || strings.Contains(err.Error(), "withheld") {
			t.Fatal("accepted invalid or private inventory")
		}
	}
}

func TestRuntimeListCronAndEphemeral(t *testing.T) {
	raw := strings.NewReplacer("apps/v1", "batch/v1", "ReplicaSet", "Job", "Deployment", "CronJob", "initContainers", "ephemeralContainers", "initContainerStatuses", "ephemeralContainerStatuses").Replace(mixedInventory)
	raw = strings.Replace(raw, `"items":[`, `"items":[{"apiVersion":"v1","kind":"Node","metadata":{"name":"unused","uid":"other"},"status":{"nodeInfo":{"operatingSystem":"linux","architecture":"s390x"}}},`, 1)
	data, view, err := RuntimeList("west", "public", [][]byte{[]byte(raw)})
	if err != nil || view.Rows[0].Owner != "CronJob/shop" || view.Rows[2].Group != "ephemeral" || bytes.Contains(data, []byte("s390x")) {
		t.Fatal(view, err)
	}
}
