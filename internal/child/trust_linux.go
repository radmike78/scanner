package child

import (
	"os"
	"path/filepath"
	"syscall"
)

// Only the service account or root can maintain a local verification program.
// An ancestor like /tmp can be sticky if the next entry is independently
// owner checked. Refuse direct placement in a shared directory.
func trustedPath(path string) bool {
	parent := filepath.Dir(path)
	for p := path; ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil {
			return false
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 && int64(stat.Uid) != int64(os.Geteuid()) {
			return false
		}
		mode := info.Mode()
		if mode&os.ModeSymlink == 0 && mode.Perm()&0022 != 0 && (p == path || p == parent || mode&os.ModeSticky == 0) {
			return false
		}
		if p == filepath.Dir(p) {
			return true
		}
	}
}
