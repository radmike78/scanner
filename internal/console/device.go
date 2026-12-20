package console

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Narrow OIDC device grant profile for a managed workstation. No token,
// provider metadata or browser request can select a destination.
type deviceConfig struct {
	Schema       string     `json:"schema"`
	Federation   federation `json:"federation"`
	Subject      string     `json:"subject"`
	Device       string     `json:"device_endpoint"`
	Token        string     `json:"token_endpoint"`
	Verification string     `json:"verification_uri"`
	CA           string     `json:"issuer_ca"`
	ConsoleCA    string     `json:"console_ca"`
	Port         int        `json:"console_port"`
	Certificate  string     `json:"certificate"`
	Key          string     `json:"key"`
	Snapshot     string     `json:"snapshot_sha256"`
	Current      bool       `json:"current_stream,omitempty"`
}
type deviceChallenge struct {
	Code         string `json:"device_code"`
	User         string `json:"user_code"`
	Verification string `json:"verification_uri"`
	Lifetime     int    `json:"expires_in"`
	Interval     int    `json:"interval,omitempty"`
}
type deviceTokens struct {
	Access  string `json:"access_token"`
	ID      string `json:"id_token"`
	Type    string `json:"token_type"`
	Seconds int    `json:"expires_in"`
	Scope   string `json:"scope,omitempty"`
}
type idClaims struct {
	SAML     *samlSession `json:"saml,omitempty"`
	Issuer   string       `json:"iss"`
	Subject  string       `json:"sub"`
	Audience string       `json:"aud"`
	Nonce    string       `json:"nonce"`
	Expiry   int64        `json:"exp"`
	Issued   int64        `json:"iat"`
}

var errLogin = errors.New("device sign-in or authenticated assessment retrieval failed")
var userCode = regexp.MustCompile(`^[A-Z0-9-]{6,24}$`)
var issuerURL = regexp.MustCompile(`^https://[a-z0-9.-]+(:[0-9]{1,5})?(/[a-zA-Z0-9._~-]+)*$`)

func (d deviceConfig) valid() bool {
	if d.Schema != "krino.device/v1" || d.Port < 1024 || d.Port > 65535 || !identifier(d.Subject) || !keyPattern.MatchString(d.Snapshot) || d.Snapshot == strings.Repeat("0", 64) {
		return false
	}
	endpoints := map[string]bool{}
	for _, s := range []string{d.Federation.Issuer, d.Device, d.Token, d.Verification} {
		if len(s) > 512 || !issuerURL.MatchString(s) || strings.Contains(s, "/.") || endpoints[s] || s != d.Federation.Issuer && !strings.HasPrefix(s, d.Federation.Issuer+"/") {
			return false
		}
		endpoints[s] = true
	}
	return true
}

func deviceClient(ca string, pair tls.Certificate) (*http.Client, error) {
	b, err := privateFile(ca, 65536)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(b) {
		return nil, errLogin
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{pair}}
	return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, DisableCompression: true, MaxResponseHeaderBytes: 16384}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func exchange(ctx context.Context, client *http.Client, endpoint string, values url.Values, auth string) ([]byte, int, error) {
	var body io.Reader
	method, limit := "GET", 16<<20
	if values != nil {
		method, limit = "POST", 16384
		body = strings.NewReader(values.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, 0, errLogin
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, 0, errLogin
	}
	defer res.Body.Close()
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || res.Header.Get("Content-Encoding") != "" || len(res.Header.Values("Content-Type")) != 1 {
		return nil, 0, errLogin
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, int64(limit+1)))
	if err != nil || len(data) > limit {
		return nil, 0, errLogin
	}
	return data, res.StatusCode, nil
}

func (v *verifier) idToken(token, subject, nonce, access string, start, now time.Time) bool {
	parts := strings.SplitN(token, ".", 4)
	if len(parts) != 3 || len(token) > 4096 {
		return false
	}
	header, ok := canonical(parts[0])
	var h accessHeader
	if !ok || json.Unmarshal(header, &h, json.RejectUnknownMembers(true)) != nil || h.Type != "JWT" || h.Alg != "EdDSA" || v.keys[h.Key] == nil {
		return false
	}
	sig, ok := canonical(parts[2])
	if !ok || !ed25519.Verify(v.keys[h.Key], []byte(parts[0]+"."+parts[1]), sig) {
		return false
	}
	data, ok := canonical(parts[1])
	var c idClaims
	if !ok || json.Unmarshal(data, &c, json.RejectUnknownMembers(true)) != nil || !v.acceptsSAML(c.SAML, c.Issued, c.Expiry, now.Unix()) {
		return false
	}
	if c.SAML != nil {
		// Access signature and mTLS binding checked by allows before this call.
		parts := strings.SplitN(access, ".", 4)
		if len(parts) != 3 {
			return false
		}
		raw, ok := canonical(parts[1])
		var a accessToken
		if !ok || json.Unmarshal(raw, &a, json.RejectUnknownMembers(true)) != nil || a.SAML == nil || *a.SAML != *c.SAML {
			return false
		}
	}
	return c.Subject == subject && c.Issuer == v.config.Issuer && c.Audience == v.config.Client && c.Nonce == nonce && c.Issued >= start.Unix() && c.Issued <= now.Unix() && c.Expiry > now.Unix() && c.Expiry-c.Issued <= 300
}

// DeviceAssessment performs one read. The caller presents the short-lived
// user code only on a private controlling terminal. Raw provider errors,
// device secrets and tokens never cross this interface.
func DeviceAssessment(ctx context.Context, path string, prompt func(string, string) error) ([]byte, error) {
	data, err := privateFile(path, 32768)
	var d deviceConfig
	if err != nil || json.Unmarshal(data, &d, json.RejectUnknownMembers(true)) != nil || !d.valid() {
		return nil, errConfig
	}
	v, err := newVerifier(d.Federation)
	if err != nil || !v.coversSubjects(map[string]bool{d.Subject: true}) {
		return nil, errConfig
	}
	cert, err := privateFile(d.Certificate, 65536)
	if err != nil {
		return nil, errConfig
	}
	key, err := privateFile(d.Key, 65536)
	if err != nil {
		return nil, errConfig
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, errConfig
	}
	issuer, err := deviceClient(d.CA, pair)
	if err != nil {
		return nil, err
	}
	defer issuer.CloseIdleConnections()
	local, err := deviceClient(d.ConsoleCA, pair)
	if err != nil {
		return nil, err
	}
	defer local.CloseIdleConnections()
	start := time.Now()
	secret := make([]byte, 32)
	rand.Read(secret)
	nonce := base64.RawURLEncoding.EncodeToString(secret)
	values := url.Values{"client_id": {d.Federation.Client}, "scope": {"openid krino"}, "nonce": {nonce}}
	raw, status, err := exchange(ctx, issuer, d.Device, values, "")
	var code deviceChallenge
	if err != nil || status != 200 || json.Unmarshal(raw, &code, json.RejectUnknownMembers(true)) != nil || code.Verification != d.Verification || !userCode.MatchString(code.User) || !identifier(code.Code) || code.Lifetime <= 0 || code.Lifetime > 900 || code.Interval < 0 || code.Interval > 60 {
		return nil, errLogin
	}
	if code.Interval == 0 {
		code.Interval = 5
	}
	ctx, cancel := context.WithDeadline(ctx, start.Add(time.Duration(code.Lifetime)*time.Second))
	defer cancel()
	if ctx.Err() != nil || prompt == nil || prompt(d.Verification, code.User) != nil {
		return nil, errLogin
	}
	poll := url.Values{"client_id": {d.Federation.Client}, "grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {code.Code}}
	for {
		select {
		case <-ctx.Done():
			return nil, errLogin
		case <-time.After(time.Duration(code.Interval) * time.Second):
		}
		raw, status, err = exchange(ctx, issuer, d.Token, poll, "")
		if err != nil {
			return nil, errLogin
		}
		if status == 400 {
			var failure struct {
				Code string `json:"error"`
			}
			if json.Unmarshal(raw, &failure, json.RejectUnknownMembers(true)) != nil {
				return nil, errLogin
			}
			switch failure.Code {
			case "authorization_pending":
				continue
			case "slow_down":
				code.Interval += 5
				continue
			default:
				return nil, errLogin
			}
		}
		var tokens deviceTokens
		if status != 200 || json.Unmarshal(raw, &tokens, json.RejectUnknownMembers(true)) != nil || tokens.Type != "Bearer" || tokens.Seconds <= 0 || tokens.Seconds > 300 || tokens.Scope != "" && tokens.Scope != "krino" {
			return nil, errLogin
		}
		now := time.Now()
		auth := "Bearer " + tokens.Access
		if !v.allows(http.Header{"Authorization": {auth}}, d.Subject, pair.Certificate[0], now) || !v.idToken(tokens.ID, d.Subject, nonce, tokens.Access, start, now) {
			return nil, errLogin
		}
		endpoint := fmt.Sprintf("https://127.0.0.1:%d", d.Port)
		if d.Current {
			endpoint += "/current/" + d.Snapshot
		}
		raw, status, err = exchange(ctx, local, endpoint+"/assessment.json", nil, auth)
		var result struct {
			Schema   string `json:"schema"`
			Snapshot string `json:"snapshot_sha256"`
		}
		if err != nil || status != 200 || json.Unmarshal(raw, &result) != nil || result.Schema != "krino.report/v1" || result.Snapshot != d.Snapshot {
			return nil, errLogin
		}
		return raw, nil
	}
}
