package automation

import (
	"context"
	"encoding/json/v2"
	"os"

	"github.com/radmike78/scanner/internal/child"
)

type runner struct{}

func (runner) preflight(ctx context.Context, image string, r request) (observation, error) {
	var result observation
	if os.Geteuid() == 0 || !hash.MatchString(image) {
		return result, denied
	}
	data, err := json.Marshal(r)
	if err != nil {
		return result, failed
	}
	// Use the full local image ID. Disable remote connections, inherited
	// proxies and image-declared volumes. Podman also bounds orphan lifetime.
	guest := r.Selector != nil && isGuest(r.Selector.Profile)
	limits := []string{"--memory=384m", "--cpus=1", "--timeout=45", "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=64m"}
	if guest {
		limits = []string{"--memory=3g", "--cpus=2", "--timeout=1350", "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=1200m"}
	}
	args := []string{"--remote=false", "run", "--pull=never", "--rm", "-i",
		"--network=none", "--http-proxy=false", "--image-volume=ignore", "--read-only", "--read-only-tmpfs=false",
		"--ipc=private", "--tmpfs=/dev/shm:rw,nosuid,nodev,noexec,size=8m,mode=1777",
		"--security-opt=no-new-privileges", "--cap-drop=all", "--user=65534:65534", "--pids-limit=64"}
	args = append(args, limits...)
	args = append(args,
		"--env=HOME=/tmp", "--workdir=/tmp", "--entrypoint=/usr/bin/python3", image, "-IB", "/opt/krino/runner.py")
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + os.Getenv("HOME"), "XDG_RUNTIME_DIR=" + os.Getenv("XDG_RUNTIME_DIR")}
	var out []byte
	if guest {
		out, err = child.GuestPodman(ctx, args, env, data)
	} else {
		out, err = child.Exchange(ctx, "/usr/bin/podman", args, env, data)
	}
	if err != nil || json.Unmarshal(out, &result, json.RejectUnknownMembers(true)) != nil {
		return observation{}, failed
	}
	return result, nil
}
