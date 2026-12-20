// krino-trial runs only inside an operator-pinned, networkless disposable
// image. There are no executable paths or user source bytes on the wire.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/radmike78/scanner/internal/apptrial"
)

var refused = errors.New("trial unavailable")

type limited struct {
	data  bytes.Buffer
	limit int
}

func (b *limited) Write(p []byte) (int, error) {
	limit := b.limit
	if limit == 0 {
		limit = 160 << 10
	}
	if b.data.Len()+len(p) > limit {
		return 0, refused
	}
	return b.data.Write(p)
}

func run(ctx context.Context, example string) ([]byte, error) {
	return execute(ctx, example, "")
}

func execute(ctx context.Context, example, projectPin string) ([]byte, error) {
	var cmd *exec.Cmd
	switch example {
	case "resolve":
		if len(projectPin) != 64 {
			return nil, refused
		}
		cmd = exec.CommandContext(ctx, "python3", "-IB", "scripts/project_resolve.py")
		cmd.Stdin = bytes.NewBufferString(projectPin)
	case "java":
		cmd = exec.CommandContext(ctx, "python3", "-IB", "scripts/java_trial.py", "apache-maven-3.9.11")
	case "node":
		cmd = exec.CommandContext(ctx, "python3", "-IB", "scripts/node_trial.py", "candidate")
	case "regression":
		cmd = exec.CommandContext(ctx, "python3", "-IB", "scripts/node_trial.py", "regression")
	case "python":
		cmd = exec.CommandContext(ctx, "python3", "-IB", "scripts/pep621_trial.py", "candidate", "wheels")
	case "python-regression":
		cmd = exec.CommandContext(ctx, "python3", "-IB", "scripts/pep621_trial.py", "regression", "wheels")
	case "kubernetes":
		cmd = exec.CommandContext(ctx, "./kube.test", "-test.run", "^TestControlledDeployment$")
	default:
		return nil, refused
	}
	raw, err := invoke(cmd, 160<<10)
	if err != nil {
		return nil, refused
	}
	if example == "kubernetes" {
		var receipt []byte
		for line := range bytes.Lines(raw) {
			if data, ok := bytes.CutPrefix(line, []byte("KRINO_STAGE_RECEIPT=")); ok {
				if receipt != nil {
					return nil, refused
				}
				receipt = bytes.TrimSpace(data)
			}
		}
		return receipt, nil
	}
	return bytes.TrimSpace(raw), nil
}

func invoke(cmd *exec.Cmd, limit int) ([]byte, error) {
	// None of the console keys, signing material or operator environment is inherited.
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LANG=C", "HOME=/tmp", "GOMAXPROCS=2", "KRINO_JAVA_CHECK=/opt/krino/plan.test", "KRINO_STAGE_DEMO=1"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 3 * time.Second
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	b := limited{limit: limit}
	cmd.Stdout = &b
	if err := cmd.Run(); err != nil {
		return nil, refused
	}
	return b.data.Bytes(), nil
}

func main() {
	if serve() != nil {
		fmt.Fprintln(os.Stderr, "Cannot start the isolated exercise worker.")
		os.Exit(1)
	}
}

func configuredWorker() (*apptrial.Worker, error) {
	image, revision := os.Getenv("KRINO_TRIAL_IMAGE"), os.Getenv("KRINO_TRIAL_REVISION")
	pin := os.Getenv("KRINO_PROJECT_PIN")
	buildPin := os.Getenv("KRINO_BUILD_PIN")
	if pin == "" && buildPin != "" {
		return nil, refused
	}
	if pin == "" {
		return apptrial.New(image, revision, run)
	}
	dir, err := os.Lstat("approved-project")
	if err != nil || !dir.IsDir() || dir.Mode().Perm() != 0500 {
		return nil, refused
	}
	f, err := os.OpenFile("approved-project/job.json", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, refused
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0400 || info.Size() > 32<<20 {
		return nil, refused
	}
	data, err := io.ReadAll(io.LimitReader(f, (32<<20)+1))
	if err != nil {
		return nil, refused
	}
	// Bind the exact startup authorization in memory. No environment
	// changes, socket arguments or approval request can substitute a new pin.
	approved := func(ctx context.Context, example string) ([]byte, error) { return execute(ctx, example, pin) }
	w, err := apptrial.NewProject(image, revision, approved, pin, data)
	if err == nil && buildPin != "" {
		err = enable(w, buildPin, data)
	}
	return w, err
}

func serve() error {
	if os.Geteuid() == 0 {
		return refused
	}
	w, err := configuredWorker()
	if err != nil {
		return err
	}
	syscall.Umask(0077)
	if info, e := os.Lstat(apptrial.Socket); e == nil && info.Mode()&os.ModeSocket != 0 {
		if err := os.Remove(apptrial.Socket); err != nil {
			return err
		}
	}
	socket, err := net.Listen("unix", apptrial.Socket)
	if err != nil {
		return err
	}
	defer socket.Close()
	fmt.Println("Exercise observer SHA-256", w.Pin())
	server := http.Server{Handler: w, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4096}
	return server.Serve(socket)
}
