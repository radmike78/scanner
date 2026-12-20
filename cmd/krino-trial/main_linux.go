// krino-trial runs only inside an operator-pinned, networkless disposable
// image. There are no executable paths or user source bytes on the wire.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/radmike78/scanner/internal/apptrial"
)

var refused = errors.New("trial unavailable")

type limited struct{ data bytes.Buffer }

func (b *limited) Write(p []byte) (int, error) {
	if b.data.Len()+len(p) > 160<<10 {
		return 0, refused
	}
	return b.data.Write(p)
}

func run(ctx context.Context, example string) ([]byte, error) {
	var cmd *exec.Cmd
	switch example {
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
	// None of the console keys, signing material or operator environment is inherited.
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LANG=C", "HOME=/tmp", "GOMAXPROCS=2", "KRINO_JAVA_CHECK=/opt/krino/plan.test", "KRINO_STAGE_DEMO=1"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 3 * time.Second
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	var b limited
	cmd.Stdout = &b
	if err := cmd.Run(); err != nil {
		return nil, refused
	}
	if example == "kubernetes" {
		var receipt []byte
		for line := range bytes.Lines(b.data.Bytes()) {
			if data, ok := bytes.CutPrefix(line, []byte("KRINO_STAGE_RECEIPT=")); ok {
				if receipt != nil {
					return nil, refused
				}
				receipt = bytes.TrimSpace(data)
			}
		}
		return receipt, nil
	}
	return bytes.TrimSpace(b.data.Bytes()), nil
}

func main() {
	if serve() != nil {
		fmt.Fprintln(os.Stderr, "Cannot start the isolated exercise worker.")
		os.Exit(1)
	}
}

func serve() error {
	if os.Geteuid() == 0 {
		return refused
	}
	w, err := apptrial.New(os.Getenv("KRINO_TRIAL_IMAGE"), os.Getenv("KRINO_TRIAL_REVISION"), run)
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
