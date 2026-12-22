// Package model connects Krino to an AI model the customer already has: a
// service they pay for, or a model they run themselves. Krino ships no model
// and needs none. Everything it concludes is computed without one, and a
// connection only adds wording on top of those conclusions.
//
// The connection is deliberately narrow. It sends one request and reads one
// answer: no tools, no memory, no conversation. What is sent is built by the
// caller from evidence Krino already holds, and what comes back is treated
// as untrusted text until the caller has checked it.
package model

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Providers.
const (
	// Anthropic is the Claude API, reached with Anthropic's own SDK.
	Anthropic = "anthropic"
	// OpenAI is any endpoint that speaks the OpenAI chat-completions format.
	// That is OpenAI itself and most private model servers: vLLM, Ollama,
	// OpenShift AI and RHEL AI model serving, LM Studio, LiteLLM and others.
	OpenAI = "openai"
	// Azure is Azure OpenAI, which uses the same format with a different
	// address shape and key header.
	Azure = "azure"
)

// DefaultAnthropicModel is used when an Anthropic connection names no model.
// Claude Opus 5.6 requires 30-day data retention on the account; an
// organisation with zero data retention should set claude-opus-5-5.
const DefaultAnthropicModel = "claude-opus-5-6"

// Config is one model connection.
type Config struct {
	Name     string
	Provider string
	// Endpoint is the base address. Required for OpenAI-compatible and
	// Azure; optional for Anthropic (a gateway in front of the Claude API).
	Endpoint string
	// Model is the model ID, or the deployment name on Azure.
	Model string
	// APIKey may be empty for a private model that needs none.
	APIKey string
	// CAFile is a PEM bundle for an endpoint with a private certificate
	// authority.
	CAFile string
	// AllowHTTP permits an unencrypted connection to an address that is not
	// this machine. Off by default: what is sent describes weaknesses in
	// the customer's systems.
	AllowHTTP bool
	// APIVersion is the Azure OpenAI API version.
	APIVersion string
	// Effort is how hard an Anthropic model should think: low, medium,
	// high, xhigh or max. Empty means medium.
	Effort string
	// NoFallback stops an Anthropic request that the model declines from
	// being answered by Anthropic's default substitute model.
	NoFallback bool
	// Timeout bounds one request. Zero means two minutes.
	Timeout time.Duration
}

// Request is one question.
type Request struct {
	// System is the standing instruction; User is the material.
	System string
	User   string
	// Schema is the JSON Schema the answer must follow. Nil asks for text.
	Schema []byte
	// SchemaName names the schema for providers that want a name.
	SchemaName string
}

// Response is one answer.
type Response struct {
	Text string
	// Model is the model that actually answered, which can differ from the
	// one asked for when a provider substitutes one.
	Model string
}

// Client sends a request to a model.
type Client interface {
	Complete(ctx context.Context, req Request) (Response, error)
	// Describe names the connection for reports: provider, model and host.
	// It never includes a credential.
	Describe() Description
}

// Description is what a report says about the model used.
type Description struct {
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Model    string `json:"model"`
	// Host is where requests went, without path or credentials.
	Host string `json:"host"`
}

// ErrDeclined is returned when the model refused to answer. It is an
// expected outcome for security material, not a fault: the caller keeps
// Krino's own explanation.
var ErrDeclined = errors.New("the model declined to answer")

// DeclinedError carries why, when the provider says.
type DeclinedError struct{ Category string }

func (e *DeclinedError) Error() string {
	if e.Category != "" {
		return "the model declined to answer (" + e.Category + ")"
	}
	return ErrDeclined.Error()
}

func (e *DeclinedError) Is(target error) bool { return target == ErrDeclined }

// New builds the client for a connection after checking it is safe to use.
func New(cfg Config) (Client, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Minute
	}
	host, err := check(&cfg, true)
	if err != nil {
		return nil, err
	}
	hc, err := httpClient(cfg)
	if err != nil {
		return nil, err
	}
	d := Description{Name: cfg.Name, Provider: cfg.Provider, Model: cfg.Model, Host: host}
	if cfg.Provider == Anthropic {
		return newAnthropic(cfg, hc, d), nil
	}
	return &openAI{cfg: cfg, hc: hc, d: d}, nil
}

// Validate checks a connection's settings without its credential, so a
// mistake is caught when the connection is saved and not at first use.
func Validate(cfg Config) error {
	_, err := check(&cfg, false)
	return err
}

// check fills in defaults and returns the host requests will go to.
func check(cfg *Config, needKey bool) (string, error) {
	cfg.Provider = strings.ToLower(strings.TrimSpace(cfg.Provider))
	if cfg.Provider == "" {
		if cfg.Endpoint == "" {
			return "", errors.New("a model connection needs a provider (anthropic, openai or azure) or an endpoint")
		}
		cfg.Provider = OpenAI
	}
	switch cfg.Provider {
	case Anthropic:
		if cfg.Model == "" {
			cfg.Model = DefaultAnthropicModel
		}
		if needKey && cfg.APIKey == "" {
			return "", errors.New("the Anthropic provider needs an api_key secret")
		}
		switch cfg.Effort {
		case "", "low", "medium", "high", "xhigh", "max":
		default:
			return "", fmt.Errorf("effort %q is not one of low, medium, high, xhigh, max", cfg.Effort)
		}
	case OpenAI, Azure:
		if cfg.Endpoint == "" {
			return "", fmt.Errorf("the %s provider needs an endpoint", cfg.Provider)
		}
		if cfg.Model == "" {
			return "", fmt.Errorf("the %s provider needs a model (the deployment name on Azure)", cfg.Provider)
		}
		if needKey && cfg.Provider == Azure && cfg.APIKey == "" {
			return "", errors.New("the azure provider needs an api_key secret")
		}
	default:
		return "", fmt.Errorf("unknown provider %q: use anthropic, openai or azure", cfg.Provider)
	}
	if cfg.Endpoint == "" {
		return "api.anthropic.com", nil
	}
	u, err := checkEndpoint(cfg.Endpoint, cfg.AllowHTTP)
	if err != nil {
		return "", err
	}
	return u.Host, nil
}

// checkEndpoint refuses addresses that would leak what is sent or the key.
func checkEndpoint(raw string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("endpoint %q is not an address", raw)
	}
	if u.User != nil {
		return nil, errors.New("put the credential in the api_key secret, not in the endpoint address")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the endpoint must not carry a query or fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowHTTP && !loopback(u.Hostname()) {
			return nil, fmt.Errorf("endpoint %s is not encrypted. Findings about your systems would cross the network in the clear. Use https, or set allow_http=true if the path to this model is already private", u.Host)
		}
	default:
		return nil, fmt.Errorf("endpoint scheme %q is not http or https", u.Scheme)
	}
	return u, nil
}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// httpClient verifies certificates, honours a private authority, and never
// follows a redirect: a redirect would carry the key and the findings to a
// host nobody configured.
func httpClient(cfg Config) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("ca_file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ca_file %s holds no certificate", cfg.CAFile)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{
		Transport: tr,
		Timeout:   cfg.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("the model endpoint answered with a redirect, which is not followed")
		},
	}, nil
}
