package console

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRevocationPolicy(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, IsCA: true, BasicConstraintsValid: true, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, root, root, pub, key)
	must(t, err)
	ca, err := x509.ParseCertificate(der)
	must(t, err)
	trust := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	list := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Minute), RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(2), RevocationTime: now, ReasonCode: 1}}}
	raw, err := x509.CreateRevocationList(rand.Reader, list, ca, key)
	must(t, err)
	file := filepath.Join(t.TempDir(), "list.der")
	write := func(b []byte) crlFile { must(t, os.WriteFile(file, b, 0600)); return crlFile{file, hashHex(b)} }
	cfg := write(raw)
	policy, err := loadRevocations(cfg, trust, now)
	must(t, err)
	good := []*x509.Certificate{{SerialNumber: big.NewInt(3)}, ca}
	bad := []*x509.Certificate{{SerialNumber: big.NewInt(2)}, ca}
	if !policy.allows(good, now) || policy.allows(bad, now) || policy.allows(good, list.NextUpdate) || policy.allows(good[:1], now) || policy.allows(good, now.Add(-time.Second)) {
		t.Fatal("issuer, revocation or expiry")
	}
	reject := func(cfg crlFile, ca []byte, at time.Time) {
		t.Helper()
		if _, err := loadRevocations(cfg, ca, at); err == nil {
			t.Fatal("accepted invalid revocations")
		}
	}
	reject(cfg, trust, list.NextUpdate)
	reject(cfg, trust, now.Add(-time.Second))
	reject(cfg, append(trust, trust...), now)
	raw[len(raw)-1] ^= 1
	changed := write(raw)
	reject(cfg, trust, now)
	reject(changed, trust, now)
	list.ExtraExtensions = []pkix.Extension{{Id: []int{2, 5, 29, 27}, Value: []byte{2, 1, 0}, Critical: true}}
	delta, err := x509.CreateRevocationList(rand.Reader, list, ca, key)
	must(t, err)
	reject(write(delta), trust, now)
}
