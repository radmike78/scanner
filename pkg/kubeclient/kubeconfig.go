package kubeclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/radmike78/scanner/internal/child"
	"github.com/radmike78/scanner/internal/fileguard"
)

// kubeconfig is the subset of the kubeconfig format Krino reads.
type kubeconfig struct {
	CurrentContext string `json:"current-context"`
	Clusters       []struct {
		Name    string `json:"name"`
		Cluster struct {
			Server                   string `json:"server"`
			CertificateAuthority     string `json:"certificate-authority"`
			CertificateAuthorityData string `json:"certificate-authority-data"`
			InsecureSkipTLSVerify    bool   `json:"insecure-skip-tls-verify"`
			TLSServerName            string `json:"tls-server-name"`
		} `json:"cluster"`
	} `json:"clusters"`
	Users []struct {
		Name string `json:"name"`
		User struct {
			Token                 string    `json:"token"`
			TokenFile             string    `json:"tokenFile"`
			ClientCertificate     string    `json:"client-certificate"`
			ClientCertificateData string    `json:"client-certificate-data"`
			ClientKey             string    `json:"client-key"`
			ClientKeyData         string    `json:"client-key-data"`
			Exec                  *ExecSpec `json:"exec"`
			AuthProvider          *struct {
				Name string `json:"name"`
			} `json:"auth-provider"`
			Username string `json:"username"`
		} `json:"user"`
	} `json:"users"`
	Contexts []struct {
		Name    string `json:"name"`
		Context struct {
			Cluster string `json:"cluster"`
			User    string `json:"user"`
		} `json:"context"`
	} `json:"contexts"`
}

// ExecSpec is a kubeconfig exec credential plugin.
type ExecSpec struct {
	APIVersion string   `json:"apiVersion"`
	Command    string   `json:"command"`
	Args       []string `json:"args"`
	Env        []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"env"`
	ProvideClusterInfo bool `json:"provideClusterInfo"`
}

// LoadOptions control how a kubeconfig is turned into a Config.
type LoadOptions struct {
	Context string
	// AllowInsecure permits inspecting an old configuration only. New refuses it.
	AllowInsecure bool
	// AllowExec permits exec credential plugins. A kubeconfig names a
	// program to run; running it is a decision, so it is opt-in.
	AllowExec bool
}

// FromKubeconfig reads a kubeconfig file. Relative paths in it are resolved
// against the file's directory, as kubectl does.
func FromKubeconfig(path string, opt LoadOptions) (Config, error) {
	raw, err := fileguard.Read(path, 4<<20, true)
	if err != nil {
		return Config{}, err
	}
	return ParseKubeconfig(raw, filepath.Dir(path), opt)
}

// ParseKubeconfig turns kubeconfig bytes into a Config.
func ParseKubeconfig(raw []byte, baseDir string, opt LoadOptions) (Config, error) {
	var kc kubeconfig
	if err := yaml.Unmarshal(raw, &kc); err != nil {
		return Config{}, fmt.Errorf("kubeconfig: %w", err)
	}
	ctxName := opt.Context
	if ctxName == "" {
		ctxName = kc.CurrentContext
	}
	var clusterName, userName string
	for _, c := range kc.Contexts {
		if c.Name == ctxName {
			clusterName, userName = c.Context.Cluster, c.Context.User
		}
	}
	if clusterName == "" {
		if len(kc.Contexts) == 1 && ctxName == "" {
			clusterName, userName = kc.Contexts[0].Context.Cluster, kc.Contexts[0].Context.User
			ctxName = kc.Contexts[0].Name
		} else {
			return Config{}, fmt.Errorf("kubeconfig has no context %q", ctxName)
		}
	}
	var cfg Config
	found := false
	for _, c := range kc.Clusters {
		if c.Name != clusterName {
			continue
		}
		found = true
		cfg.Server = c.Cluster.Server
		cfg.ServerName = c.Cluster.TLSServerName
		switch {
		case c.Cluster.CertificateAuthorityData != "":
			ca, err := base64.StdEncoding.DecodeString(c.Cluster.CertificateAuthorityData)
			if err != nil {
				return Config{}, fmt.Errorf("certificate-authority-data: %w", err)
			}
			cfg.CAData = ca
		case c.Cluster.CertificateAuthority != "":
			ca, err := fileguard.Read(resolve(baseDir, c.Cluster.CertificateAuthority), 4<<20, false)
			if err != nil {
				return Config{}, err
			}
			cfg.CAData = ca
		}
		if c.Cluster.InsecureSkipTLSVerify {
			if !opt.AllowInsecure {
				return Config{}, errors.New("this kubeconfig disables certificate verification, configure the cluster CA")
			}
			// Legacy parsing remains possible for inspection only. New rejects this config.
			cfg.Insecure = true
		}
	}
	if !found {
		return Config{}, fmt.Errorf("kubeconfig has no cluster %q", clusterName)
	}
	for _, u := range kc.Users {
		if u.Name != userName {
			continue
		}
		usr := u.User
		cfg.Describe = "kubeconfig user " + userName
		switch {
		case usr.Token != "":
			cfg.Token = usr.Token
		case usr.TokenFile != "":
			tf := resolve(baseDir, usr.TokenFile)
			cfg.TokenSource = func(context.Context) (string, time.Time, error) {
				b, err := fileguard.Read(tf, 1<<20, true)
				// Re-read every few minutes: projected tokens rotate.
				return strings.TrimSpace(string(b)), time.Now().Add(5 * time.Minute), err
			}
		case usr.Exec != nil:
			if !opt.AllowExec {
				return Config{}, fmt.Errorf("this kubeconfig authenticates by running %q (an exec credential plugin); "+
					"allow it with --allow-exec, or add the platform as a native integration so no external program is needed", usr.Exec.Command)
			}
			spec := *usr.Exec
			server, ca := cfg.Server, cfg.CAData
			cfg.TokenSource = func(ctx context.Context) (string, time.Time, error) {
				return runExec(ctx, spec, server, ca)
			}
			cfg.Describe += " (exec: " + filepath.Base(usr.Exec.Command) + ")"
		case usr.AuthProvider != nil:
			return Config{}, fmt.Errorf("this kubeconfig uses the removed %q auth-provider; regenerate it with the platform's exec plugin", usr.AuthProvider.Name)
		}
		if usr.ClientCertificateData != "" || usr.ClientCertificate != "" {
			cert, err := dataOrFile(usr.ClientCertificateData, usr.ClientCertificate, baseDir, false)
			if err != nil {
				return Config{}, fmt.Errorf("client certificate: %w", err)
			}
			key, err := dataOrFile(usr.ClientKeyData, usr.ClientKey, baseDir, true)
			if err != nil {
				return Config{}, fmt.Errorf("client key: %w", err)
			}
			cfg.CertData, cfg.KeyData = cert, key
		}
	}
	cfg.Describe = strings.TrimSpace(cfg.Describe + " in context " + ctxName)
	return cfg, nil
}

func dataOrFile(data, file, base string, private bool) ([]byte, error) {
	if data != "" {
		return base64.StdEncoding.DecodeString(data)
	}
	return fileguard.Read(resolve(base, file), 4<<20, private)
}

func resolve(base, p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(base, p)
}

// runExec runs an exec credential plugin and reads its ExecCredential.
func runExec(ctx context.Context, spec ExecSpec, server string, ca []byte) (string, time.Time, error) {
	env := os.Environ()
	for _, e := range spec.Env {
		env = append(env, e.Name+"="+e.Value)
	}
	apiVersion := spec.APIVersion
	if apiVersion == "" {
		apiVersion = "client.authentication.k8s.io/v1"
	}
	info := map[string]any{
		"apiVersion": apiVersion,
		"kind":       "ExecCredential",
		"spec":       map[string]any{"interactive": false},
	}
	if spec.ProvideClusterInfo {
		info["spec"].(map[string]any)["cluster"] = map[string]any{
			"server": server, "certificate-authority-data": base64.StdEncoding.EncodeToString(ca),
		}
	}
	infoJSON, _ := json.Marshal(info)
	env = append(env, "KUBERNETES_EXEC_INFO="+string(infoJSON))
	out, err := child.Capture(ctx, spec.Command, spec.Args, env)
	if err != nil {
		return "", time.Time{}, errors.New("credential plugin failed")
	}
	defer clear(out)
	var cred struct {
		Status struct {
			Token               string    `json:"token"`
			ExpirationTimestamp time.Time `json:"expirationTimestamp"`
		} `json:"status"`
	}
	if err := json.Unmarshal(out, &cred); err != nil {
		return "", time.Time{}, fmt.Errorf("%s returned no ExecCredential: %w", spec.Command, err)
	}
	if cred.Status.Token == "" {
		return "", time.Time{}, fmt.Errorf("%s returned no token (client-certificate credentials from plugins are not supported)", spec.Command)
	}
	return cred.Status.Token, cred.Status.ExpirationTimestamp, nil
}
