package main

import (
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
		f.Close()
		if err != nil || int64(len(data)) != st.Size() {
			return failure("projected data")
		}
		// Safe to retry after a failed init. Only this init container has a
		// writable mount and no application starts before it succeeds.
		if err := to.Remove(name); err != nil && !os.IsNotExist(err) {
			return err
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
