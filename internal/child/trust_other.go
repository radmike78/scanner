//go:build !linux

package child

// Other platforms rely on administrator-managed program directories.
// Resolve still enforces absolute lookup, regular files and file permissions.
func trustedPath(string) bool { return true }
