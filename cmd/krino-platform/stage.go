package main

import (
	"errors"
	"io"
	"os"
)

// stage runs only as the unprivileged init container. Kubernetes projects
// immutable Secret keys as links. Confine all reads to the mounted volume,
// then let the main process read owner-only regular files from tmpfs.
func stageCredentials(src, dst, role string) error {
	keys := []string{"db.json", "ca.pem", "password"}
	switch role {
	case "worker":
	case "console", "current":
		keys = append(keys, "console.json", "server.crt", "server.key", "client-ca.pem")
	default:
		return failure("credential profile")
	}
	from, err := os.OpenRoot(src)
	if err != nil {
		return err
	}
	defer from.Close()
	to, err := os.OpenRoot(dst)
	if err != nil {
		return err
	}
	defer to.Close()
	// A failed init may leave files in the memory volume. Remove credentials
	// that are no longer projected before a retry can launch the application.
	for _, name := range []string{"db.json", "ca.pem", "password", "console.json", "server.crt", "server.key", "client-ca.pem", "producer.pem", "policy.json", "client.crl", "federation.pem"} {
		if err := to.Remove(name); err != nil && !os.IsNotExist(err) {
			return failure("credential cleanup")
		}
	}
	if role == "current" {
		keys = append(keys, "producer.pem", "policy.json")
	}
	if role == "console" || role == "current" {
		for _, name := range []string{"client.crl", "federation.pem"} {
			if _, err := from.Lstat(name); err == nil {
				keys = append(keys, name)
			} else if !os.IsNotExist(err) {
				return err
			}
		}
	}
	for _, name := range keys {
		st, err := from.Stat(name)
		if err != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > 128<<10 {
			return failure("projected files")
		}
		f, err := from.Open(name)
		if err != nil {
			return err
		}
		data, err := io.ReadAll(io.LimitReader(f, (128<<10)+1))
		err = errors.Join(err, f.Close())
		if err != nil || int64(len(data)) != st.Size() {
			return failure("projected data")
		}
		out, err := to.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, err = out.Write(data)
		closed := out.Close()
		if err != nil || closed != nil {
			return failure("private staging")
		}
	}
	return nil
}
