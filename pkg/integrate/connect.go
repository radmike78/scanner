package integrate

import (
	"context"
	"fmt"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/kubeclient"
)

// Connection is a live, authenticated cluster connection.
type Connection struct {
	Integration Integration
	Client      *kubeclient.Client
	// Notes are configuration facts that bear on security, found while
	// connecting (an API open to the internet, an admin backdoor enabled).
	Notes Notes
}

// Connect opens a connection to a cluster integration using the method its
// platform documents for non-interactive tools.
func Connect(ctx context.Context, in Integration) (*Connection, error) {
	var (
		c     *kubeclient.Client
		notes Notes
		err   error
	)
	switch in.Kind {
	case KindKubernetes, KindOpenShift:
		c, err = tokenOrKubeconfig(in)
	case KindNutanix:
		c, notes, err = nutanixClient(ctx, in)
	case KindEKS:
		c, notes, err = eksClient(ctx, in)
	case KindAKS:
		c, notes, err = aksClient(ctx, in)
	case KindGKE:
		c, notes, err = gkeClient(ctx, in)
	case KindRancher:
		c, notes, err = rancherClient(ctx, in)
	case KindVSphere:
		c, notes, err = vsphereClient(ctx, in)
	case KindRegistry:
		return nil, fmt.Errorf("%s is a registry, not a cluster", in.Name)
	case KindModel:
		return nil, fmt.Errorf("%s is an AI model, not a cluster", in.Name)
	case KindGitHub:
		return nil, fmt.Errorf("%s is a source repository, not a cluster", in.Name)
	default:
		return nil, fmt.Errorf("unknown kind %q", in.Kind)
	}
	if err != nil {
		return nil, fmt.Errorf("%s (%s): %w", in.Name, in.Kind, err)
	}
	return &Connection{Integration: in, Client: c, Notes: notes}, nil
}

// tokenOrKubeconfig connects with either a kubeconfig (path, context) or an
// endpoint, a bearer token and a CA file. The token form is what OpenShift
// and any distribution give a ServiceAccount; the kubeconfig form is what
// most platforms hand out (NKP, TKG, k3s, RKE2, kind).
func tokenOrKubeconfig(in Integration) (*kubeclient.Client, error) {
	if kc := in.Setting("kubeconfig"); kc != "" {
		cfg, err := kubeclient.FromKubeconfig(kc, kubeclient.LoadOptions{
			Context: in.Setting("context"), AllowExec: in.Setting("allow_exec") == "true", AllowInsecure: in.Setting("allow_insecure") == "true",
		})
		if err != nil {
			return nil, err
		}
		return kubeclient.New(cfg)
	}
	cfg := kubeclient.Config{Server: in.Endpoint, Describe: "token from " + in.Secrets["token"]}
	if caFile := in.Setting("ca_file"); caFile != "" {
		ca, err := fileguard.Read(caFile, 4<<20, false)
		if err != nil {
			return nil, err
		}
		cfg.CAData = ca
	}
	if in.Setting("allow_insecure") == "true" {
		cfg.Insecure = true
	}
	// The token is re-read before it expires, so a projected or rotated
	// token file keeps working without restarting anything.
	cfg.TokenSource = func(context.Context) (string, time.Time, error) {
		tok, err := in.Secret("token")
		return tok, now().Add(5 * time.Minute), err
	}
	return kubeclient.New(cfg)
}
