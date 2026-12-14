package console

import (
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestPolicyBoundTLS(t *testing.T) {
	const policy = "1.3.6.1.4.1.32473.1"
	for _, revoked := range []int64{99, 3} {
		c, clients := fixtureWithRevocation(t, big.NewInt(revoked))
		members := c.Tenants[0].Members
		for _, pin := range []string{"2.5.29.32.0", "bad", "1.03.6.1.4.1.32473.1"} {
			members[0].Policy = pin
			if _, err := configure(c); err == nil {
				t.Fatalf("accepted policy %s", pin)
			}
		}
		members[0].Policy = policy
		members[1].Policy = policy
		incomplete := c
		incomplete.ClientCRL = nil
		if _, err := configure(incomplete); err == nil {
			t.Fatal("missing CRL")
		}
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		must(t, err)
		c.Port = ln.Addr().(*net.TCPAddr).Port
		srv, err := configure(c)
		must(t, err)
		svc := srv.Handler.(*service)
		der := clients["viewer"].Transport.(*http.Transport).TLSClientConfig.Certificates[0].Certificate[0]
		cert, err := x509.ParseCertificate(der)
		must(t, err)
		for _, change := range []func(*x509.Certificate){
			func(x *x509.Certificate) { x.KeyUsage = 0 },
			func(x *x509.Certificate) { x.ExtKeyUsage = nil },
			func(x *x509.Certificate) { x.IsCA = true },
			func(x *x509.Certificate) { x.Policies = nil },
		} {
			bad := *cert
			change(&bad)
			if _, ok := svc.identify(&bad, time.Now()); ok {
				t.Fatal("invalid leaf profile")
			}
		}
		done := make(chan error, 1)
		go func() { done <- srv.ServeTLS(ln, "", "") }()
		t.Cleanup(func() {
			srv.Close()
			if err := <-done; err != http.ErrServerClosed {
				t.Error(err)
			}
		})
		want := 200
		if revoked == 3 {
			want = 403
		}
		for who, status := range map[string]int{"viewer": want, "analyst": 403} {
			res, err := clients[who].Get("https://" + srv.Addr + "/")
			must(t, err)
			res.Body.Close()
			if res.StatusCode != status {
				t.Fatalf("%s got %d expected %d", who, res.StatusCode, status)
			}
		}
	}
}
