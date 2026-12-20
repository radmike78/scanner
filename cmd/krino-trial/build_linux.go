package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"

	"github.com/radmike78/scanner/internal/apptrial"
	"github.com/radmike78/scanner/internal/rebuild"
)

func checksum(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func sealed(root *os.Root, name, pin string, limit int64) ([]byte, error) {
	st, err := root.Lstat(name)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0400 || st.Size() < 1 || st.Size() > limit {
		return nil, refused
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, refused
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(info, st) {
		return nil, refused
	}
	sys, ok := info.Sys().(*syscall.Stat_t)
	if !ok || sys.Nlink != 1 || int(sys.Uid) != os.Geteuid() && sys.Uid != 0 {
		return nil, refused
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) != st.Size() || checksum(raw) != pin {
		return nil, refused
	}
	return raw, nil
}

type construction struct {
	targets, approved map[string][2]string
	scope             apptrial.BuildScope
	pin, tool         string
}

func (c construction) inputs() ([]byte, []byte, []string, error) {
	root, err := os.OpenRoot("approved-project")
	if err != nil {
		return nil, nil, nil, refused
	}
	defer root.Close()
	if _, err = sealed(root, "build.json", c.pin, 4096); err != nil {
		return nil, nil, nil, refused
	}
	source, err := sealed(root, "source.tar", c.scope.Source, 5<<20)
	if err != nil {
		return nil, nil, nil, refused
	}
	files, start, err := rebuild.Sources(source, c.tool, c.scope.Entry)
	if err != nil {
		return nil, nil, nil, refused
	}
	base, err := sealed(root, "runtime.tar", c.scope.Runtime, 64<<20)
	if err != nil {
		return nil, nil, nil, refused
	}
	request, err := json.Marshal(map[string]any{"job_sha256": c.scope.Job, "entry": c.scope.Entry, "sources": files})
	return request, base, start, err
}

func enable(w *apptrial.Worker, pin string, job []byte) error {
	root, err := os.OpenRoot("approved-project")
	if err != nil {
		return refused
	}
	defer root.Close()
	raw, err := sealed(root, "build.json", pin, 4096)
	if err != nil {
		return refused
	}
	var j struct {
		Approved map[string][2]string `json:"approved"`
		Review   struct {
			Targets map[string][2]string `json:"targets"`
			Tool    string               `json:"tool"`
		} `json:"review"`
	}
	c := construction{pin: pin}
	if json.Unmarshal(job, &j) != nil || json.Unmarshal(raw, &c.scope, json.RejectUnknownMembers(true)) != nil {
		return refused
	}
	c.tool = j.Review.Tool
	c.targets, c.approved = j.Review.Targets, j.Approved
	if err := w.EnableBuild(pin, raw, c.run); err != nil {
		return err
	}
	if _, _, _, err := c.inputs(); err != nil {
		return err
	}
	return c.available()
}

func (c construction) available() error {
	st, err := os.Lstat("candidates")
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return refused
	}
	if _, err = os.Lstat("candidates/" + c.pin); !os.IsNotExist(err) {
		return refused
	}
	return nil
}

// No path supplied by an application or client is ever written to disk.
// mkdir is the single-use reservation. A crash or cancellation consumes
// this scope as well. Only a final signed held record identifies a candidate.
func (c construction) run(ctx context.Context, ticket string, validate func([]byte) bool) (apptrial.BuildReceipt, func() error, error) {
	var r apptrial.BuildReceipt
	if c.available() != nil || os.Mkdir("candidates/"+c.pin, 0700) != nil || syncDir(".") != nil {
		return r, nil, refused
	}
	input, base, start, err := c.inputs()
	if err != nil {
		return r, nil, refused
	}
	cmd := exec.CommandContext(ctx, "python3", "-IB", "scripts/application_build.py")
	cmd.Stdin = bytes.NewReader(input)
	raw, err := invoke(cmd, 36<<20)
	if err != nil || ctx.Err() != nil {
		return r, nil, refused
	}
	var output struct {
		Resolution jsontext.Value    `json:"resolution"`
		Files      map[string][]byte `json:"files"`
	}
	if json.Unmarshal(raw, &output, json.RejectUnknownMembers(true)) != nil || !validate(output.Resolution) {
		return r, nil, refused
	}
	image, err := rebuild.Assemble(base, c.scope.Base, output.Files, start)
	if err != nil || ctx.Err() != nil {
		return r, nil, refused
	}
	graph, err := image.Compare(c.tool, output.Files, c.targets, c.approved)
	if err != nil {
		return r, nil, refused
	}
	components, err := json.Marshal(graph, json.Deterministic(true))
	if err != nil {
		return r, nil, refused
	}
	inventory := map[string]string{}
	for file, data := range output.Files {
		inventory[file] = checksum(data)
	}
	index, err := json.Marshal(inventory, json.Deterministic(true))
	if err != nil {
		return r, nil, refused
	}
	r = apptrial.BuildReceipt{Components: checksum(components), Observed: graph.Targets, Unknown: graph.Unknown, Pin: c.pin, Approval: ticket, Manifest: image.Manifest, Layer: image.Layer,
		Count: len(inventory), Bytes: len(image.Archive), Archive: checksum(image.Archive), Inventory: checksum(index), Resolution: checksum(output.Resolution)}
	dir, err := os.OpenRoot("candidates/" + c.pin)
	if err != nil {
		return r, nil, refused
	}
	defer dir.Close()
	for name, data := range map[string][]byte{"components.json": components, "resolution.json": output.Resolution, "inventory.json": index, "unverified.tmp": image.Archive} {
		if ctx.Err() != nil || storeFile(dir, name, data) != nil {
			return r, nil, refused
		}
	}
	// Cancellation races are resolved by the worker under its state lock.
	return r, func() error {
		if ctx.Err() != nil {
			return refused
		}
		d, err := os.OpenRoot("candidates/" + c.pin)
		if err != nil {
			return refused
		}
		defer d.Close()
		if err := d.Link("unverified.tmp", "held.tar"); err != nil {
			return err
		}
		if err := d.Remove("unverified.tmp"); err != nil {
			return err
		}
		return syncDir(c.pin)
	}, nil
}

func storeFile(dir *os.Root, name string, data []byte) error {
	f, err := dir.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
	if err != nil {
		return refused
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if f.Close() != nil || err != nil {
		return refused
	}
	return nil
}

func syncDir(name string) error {
	root, err := os.OpenRoot("candidates")
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
