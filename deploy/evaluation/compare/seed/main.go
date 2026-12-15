// Build-only writer for a single synthetic Trivy advisory. No feed inputs.
package main

import (
	bolt "go.etcd.io/bbolt"
	"log"
	"os"
)

func main() {
	if err := write(); err != nil {
		log.Fatal(err)
	}
}

func write() error {
	if err := os.Mkdir("db", 0700); err != nil {
		return err
	}
	db, err := bolt.Open("db/trivy.db", 0644, nil)
	if err != nil {
		return err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		const id = "KRINO-LAB-0001"
		const source = "npm::Krino synthetic"
		for _, entry := range []struct {
			path       []string
			key, value string
		}{
			{[]string{"data-source"}, source, `{"ID":"krino-lab","Name":"Krino synthetic"}`},
			{[]string{source, "krino-inert-marker"}, id, `{"VulnerableVersions":["< 1.0.1"],"PatchedVersions":[">= 1.0.1"]}`},
			{[]string{"vulnerability"}, id, `{"Title":"Synthetic evaluation only","Severity":"HIGH"}`},
		} {
			b, e := tx.CreateBucketIfNotExists([]byte(entry.path[0]))
			if e != nil {
				return e
			}
			for _, child := range entry.path[1:] {
				b, e = b.CreateBucketIfNotExists([]byte(child))
				if e != nil {
					return e
				}
			}
			if e = b.Put([]byte(entry.key), []byte(entry.value)); e != nil {
				return e
			}
		}
		return nil
	})
	closed := db.Close()
	if err != nil {
		return err
	}
	return closed
}
