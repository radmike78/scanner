package access

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

const (
	// Iterations follows current guidance for PBKDF2 with HMAC-SHA-256.
	// PBKDF2 is used because it is available where only approved
	// cryptography may run.
	iterations  = 600_000
	minPassword = 12
	maxPassword = 256
)

var (
	nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{0,63}$`)

	// ErrSignIn is the one answer to a sign-in that did not work, whatever
	// the reason, so that it does not say which names exist.
	ErrSignIn = errors.New("that name and password do not match an account")
	// ErrLastAdmin is returned rather than leave nobody able to manage
	// the console.
	ErrLastAdmin = errors.New("that would leave no administrator who can sign in")
)

// CleanName puts a sign-in name in the one form Krino stores.
func CleanName(name string) (string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !nameRE.MatchString(name) {
		return "", errors.New("a sign-in name is 1 to 64 lowercase letters, digits, dots, dashes, underscores or @, starting with a letter or digit")
	}
	return name, nil
}

// CheckPassword says whether a password is acceptable for a person. Length
// is what makes a password hard to guess, so that is what is asked for.
func CheckPassword(name, password string) error {
	switch {
	case len(password) < minPassword:
		return fmt.Errorf("a password needs at least %d characters", minPassword)
	case len(password) > maxPassword:
		return fmt.Errorf("a password can be at most %d characters", maxPassword)
	case strings.EqualFold(password, name):
		return errors.New("a password cannot be the sign-in name")
	}
	return nil
}

// TemporaryPassword makes a password for someone else to use once.
func TemporaryPassword() string {
	t := rand.Text()
	return t[0:5] + "-" + t[5:10] + "-" + t[10:15] + "-" + t[15:20]
}

func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, iterations, 32)
	if err != nil {
		return "", err
	}
	return "pbkdf2-sha256$" + strconv.Itoa(iterations) + "$" + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(key), nil
}

// matches reports whether a password is the one a hash was made from.
func matches(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	n, err := strconv.Atoi(parts[1])
	if err != nil || n < 100_000 || n > 10_000_000 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[2])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(salt) < 8 || len(want) < 16 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, n, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// decoy is checked when a name is unknown, so that an unknown name takes as
// long to refuse as a wrong password.
var decoy = sync.OnceValue(func() string {
	h, _ := hashPassword(rand.Text())
	return h
})
