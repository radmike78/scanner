package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/platform"
)

func TestFleetLocalRelay(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	key, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p := relayPolicy{Schema: "krino.fleet-relay/v1", Tenant: "acme", Socket: filepath.Join(dir, "relay"), Key: base64.RawURLEncoding.EncodeToString(key), Priorities: []string{"High", "Urgent"}, Owners: []string{"team-red"}}
	ln, err := net.Listen("unix", p.Socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	batches := []platform.FleetBatch{
		{Sequence: 13, Alerts: []platform.FleetAlert{{Priority: "High", Owner: "team-blue"}}},
		{Sequence: 15, Alerts: []platform.FleetAlert{
			{Priority: "Urgent", Owner: "team-red", Workload: "sensitive", Kind: "exception_expiring"},
			{Priority: "Routine", Owner: "team-red", Kind: "deadline_missed"},
			{Priority: "High", Owner: "team-red", Kind: "deadline_approaching"},
		}},
	}
	if _, err = p.forward(ctx, "foreign", "manager", 0, batches); err == nil {
		t.Fatal("cross tenant")
	}
	if _, err = p.forward(ctx, "acme", "reader", 0, batches); err == nil {
		t.Fatal("reader sent notifications")
	}
	sent := make(chan []byte, 2)
	go func() {
		for i := 0; i < 2; i++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			body, err := bufio.NewReader(c).ReadBytes('\n')
			if err != nil {
				c.Close()
				return
			}
			sent <- body
			reply := ed25519.Sign(sk, body)
			if i == 0 {
				reply[0] ^= 1
			}
			_, _ = c.Write(reply)
			c.Close()
		}
	}()
	result, err := p.forward(ctx, "acme", "manager", 10, batches)
	if err != nil || result != (relayResult{After: 15, Accepted: 1, Filtered: 1, Tries: 2}) {
		t.Fatal(result, err)
	}
	msg := <-sent
	if !bytes.Equal(msg, <-sent) || !bytes.Contains(msg, []byte(`"urgent":1,"high":1,"other":0,"deadlines":1,"exceptions":1`)) {
		t.Fatal("retry or counts incorrect")
	}
	for _, private := range []string{"acme", "sensitive", "team-red", "team-blue", "sequence", "workload"} {
		if bytes.Contains(msg, []byte(private)) {
			t.Fatal("sensitive payload")
		}
	}
	cancel()
	if _, err = p.forward(ctx, "acme", "manager", 10, batches); err == nil {
		t.Fatal("ignored cancellation")
	}
}
