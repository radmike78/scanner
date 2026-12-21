// krino-routes is a single-session offline CI recorder. It reads framed
// data from its owner and has no target configuration or executable plugins.
package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

var refused = errors.New("route CI recording failed. Check plan, revision, implementation digests, timing and message order")

func line(in *bufio.Reader, limit int) ([]byte, error) {
	b, err := in.ReadSlice('\n')
	if err != nil || len(b) < 2 || len(b) > limit+1 {
		return nil, refused
	}
	return append([]byte(nil), b[:len(b)-1]...), nil
}

func send(out io.Writer, b []byte) error {
	n, err := out.Write(append(b, '\n'))
	if err != nil || n != len(b)+1 {
		return refused
	}
	return nil
}

func record(ctx context.Context, pin string, input io.Reader, output io.Writer) error {
	in := bufio.NewReaderSize(input, base64.StdEncoding.EncodedLen(64<<10)+1)
	encoded, err := line(in, base64.StdEncoding.EncodedLen(64<<10))
	if err != nil {
		return refused
	}
	policy, err := base64.StdEncoding.Strict().DecodeString(string(encoded))
	if err != nil || base64.StdEncoding.EncodeToString(policy) != string(encoded) {
		return refused
	}
	inventory, err := line(in, 16<<10)
	if err != nil {
		return refused
	}

	requests, answers := make(chan []byte), make(chan []byte)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Keep all writes on one goroutine. A reporter that stops sending
	// must not prevent a timeout receipt. The outer process deadline also
	// covers startup and stalled readers of stdout.
	done := make(chan []byte, 1)
	go func() {
		raw, err := report.ObserveRouteCI(ctx, policy, pin, inventory, requests, answers)
		if err != nil {
			raw = nil
		}
		done <- raw
	}()
	for {
		select {
		case <-ctx.Done():
			return refused
		case raw := <-done:
			if len(raw) == 0 || ctx.Err() != nil {
				return refused
			}
			return send(output, raw)
		case request := <-requests:
			if send(output, request) != nil {
				return refused
			}
			// The scheduler never requests a new case before this
			// answer, and stops at the first timeout.
			go func() {
				answer, err := line(in, 1024)
				if err != nil {
					cancel()
					return
				}
				select {
				case <-ctx.Done():
				case answers <- answer:
				}
			}()
		}
	}
}

func main() {
	pin := flag.String("plan-sha256", "", "independently approved SHA-256 of the exact plan bytes")
	flag.Parse()
	if flag.NArg() != 0 || len(*pin) != 64 {
		fmt.Fprintln(os.Stderr, "Supply -plan-sha256 and the approved CI stream on stdin.")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 55*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- record(ctx, *pin, os.Stdin, os.Stdout) }()
	select {
	case <-ctx.Done():
	case err := <-done:
		if err == nil && ctx.Err() == nil {
			return
		}
	}
	fmt.Fprintln(os.Stderr, refused)
	os.Exit(1)
}
