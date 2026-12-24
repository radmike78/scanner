package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/radmike78/scanner/pkg/integrate"
	"github.com/radmike78/scanner/pkg/kubeclient"
)

func integrateCmd(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: krino integrate add|list|check|grant|remove|kinds|serve-runtime|export-runtime ...")
	}
	switch args[0] {
	case "serve-runtime":
		return serveRuntime(args[1:])
	case "export-runtime":
		return exportRuntime(args[1:])
	case "add":
		return integrateAdd(args[1:])
	case "list":
		return integrateList(args[1:])
	case "check":
		return integrateCheck(args[1:])
	case "grant":
		return integrateGrant(args[1:])
	case "remove":
		return integrateRemove(args[1:])
	case "kinds":
		return integrateKinds()
	}
	return fmt.Errorf("unknown integrate subcommand %q", args[0])
}

func integrationStore(path string) integrate.Store {
	if path == "" {
		path = os.Getenv("KRINO_INTEGRATIONS")
	}
	if path == "" {
		path = integrate.DefaultPath()
	}
	return integrate.Store{Path: path}
}

type kv map[string]string

func (m kv) String() string { return "" }
func (m kv) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	if !ok || k == "" {
		return errors.New("want key=value")
	}
	m[k] = val
	return nil
}

func integrateAdd(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: krino integrate add KIND NAME [--endpoint URL] [--set key=value]... [--secret role=env:VAR|file:PATH]... [--secret-stdin role]")
	}
	kind, name := integrate.Kind(args[0]), args[1]
	fs := flag.NewFlagSet("integrate add", flag.ContinueOnError)
	endpoint := fs.String("endpoint", "", "the platform's API address (cluster API server, Rancher, Prism Central, Supervisor, registry)")
	settings, secrets := kv{}, kv{}
	fs.Var(settings, "set", "a non-secret setting, key=value (repeatable; see krino integrate kinds)")
	fs.Var(secrets, "secret", "a secret by reference, role=env:VAR or role=file:/path (repeatable). Values are never accepted here")
	stdinRole := fs.String("secret-stdin", "", "read this secret role's value from stdin and keep it in a file only you can read")
	path := fs.String("file", "", "integrations file (default $KRINO_INTEGRATIONS or ~/.config/krino/integrations.json)")
	// flag errors can include raw command line credentials.
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args[2:]); err != nil || fs.NArg() != 0 {
		return errors.New("invalid integration options (use --secret role=env:NAME or --secret-stdin role)")
	}
	st := integrationStore(*path)
	in := integrate.Integration{Name: name, Kind: kind, Endpoint: *endpoint, Settings: settings, Secrets: secrets, Added: time.Now().UTC()}
	if kind == integrate.KindModel {
		if err := checkModelSettings(in); err != nil {
			return err
		}
	}
	if kind == integrate.KindGitHub {
		if _, err := sourceOf(in); err != nil {
			return err
		}
	}
	var err error
	if *stdinRole != "" {
		err = st.PutWithSecret(in, *stdinRole, os.Stdin)
	} else {
		err = st.Put(in)
	}
	if err != nil {
		return err
	}
	fmt.Printf("added %s (%s) to %s\n", name, kind, st.Path)
	if kind == integrate.KindModel {
		fmt.Printf("next: krino integrate grant %s   (what is sent to the model, and how to scope its key)\n      krino integrate check %s   (send one harmless test question)\n      krino assess IMAGE --model %s --chat   (open the report and ask it questions)\n", name, name, name)
		return nil
	}
	if kind == integrate.KindGitHub {
		fmt.Printf("next: krino integrate grant %s   (what the token should and should not allow)\n      krino integrate check %s   (read the files named, changing nothing)\n      krino fix-libraries --bundle FILE --repository %s   (propose library updates as a pull request)\n", name, name, name)
		return nil
	}
	fmt.Printf("next: krino integrate grant %s   (what an administrator applies)\n      krino integrate check %s   (verify the connection and its permissions)\n", name, name)
	return nil
}

func integrateList(args []string) error {
	fs := flag.NewFlagSet("integrate list", flag.ContinueOnError)
	path := fs.String("file", "", "integrations file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	all, err := integrationStore(*path).List()
	if err != nil {
		return err
	}
	if len(all) == 0 {
		fmt.Println("no integrations yet: krino integrate add KIND NAME ... (krino integrate kinds lists them)")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tKIND\tENDPOINT\tSECRETS\tLAST CHECKED")
	for _, in := range all {
		var roles []string
		for r, ref := range in.Secrets {
			roles = append(roles, r+"="+strings.SplitN(ref, ":", 2)[0])
		}
		sort.Strings(roles)
		checked := "never"
		if in.Checked != nil {
			checked = in.Checked.Format("2006-01-02 15:04")
		}
		ep := in.Endpoint
		if ep == "" {
			ep = describeTarget(in)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", in.Name, in.Kind, ep, strings.Join(roles, ","), checked)
	}
	return tw.Flush()
}

func describeTarget(in integrate.Integration) string {
	switch in.Kind {
	case integrate.KindEKS:
		return in.Setting("region") + "/" + in.Setting("cluster")
	case integrate.KindAKS:
		return in.Setting("resource_group") + "/" + in.Setting("cluster")
	case integrate.KindGKE:
		return in.Setting("project") + "/" + in.Setting("location") + "/" + in.Setting("cluster")
	}
	return in.Setting("kubeconfig")
}

func integrateRemove(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: krino integrate remove NAME")
	}
	fs := flag.NewFlagSet("integrate remove", flag.ContinueOnError)
	path := fs.String("file", "", "integrations file")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if err := integrationStore(*path).Remove(args[0]); err != nil {
		return err
	}
	fmt.Printf("removed %s. Krino never held its credentials; revoke them on the platform (krino integrate grant shows how).\n", args[0])
	return nil
}

func integrateGrant(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: krino integrate grant NAME [--include-rbac] [--principal ID]")
	}
	fs := flag.NewFlagSet("integrate grant", flag.ContinueOnError)
	path := fs.String("file", "", "integrations file")
	rbac := fs.Bool("include-rbac", false, "also allow reading RBAC objects, so the plan can say what an exploited workload's service account could do next")
	principal := fs.String("principal", "", "the platform identity to bind (IAM role ARN, Entra object ID, service account email, SSO user)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	in, err := integrationStore(*path).Get(args[0])
	if err != nil {
		return err
	}
	fmt.Print(integrate.Grant(in, integrate.GrantOptions{IncludeRBAC: *rbac, Principal: *principal}))
	return nil
}

func integrateKinds() error {
	for _, k := range integrate.Kinds {
		fmt.Println(integrate.Help(k))
	}
	return nil
}

func integrateCheck(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: krino integrate check NAME [--format text|json]")
	}
	fs := flag.NewFlagSet("integrate check", flag.ContinueOnError)
	path := fs.String("file", "", "integrations file")
	format := fs.String("format", "text", "text or json")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	st := integrationStore(*path)
	in, err := st.Get(args[0])
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	return checkIntegration(ctx, os.Stdout, st, in, *format == "json")
}

// checkIntegration verifies one connection and what its credential may do,
// writing what it finds to w. It is what krino integrate check runs, and
// what the console runs when an administrator presses Check.
func checkIntegration(ctx context.Context, w io.Writer, st integrate.Store, in integrate.Integration, asJSON bool) error {
	if in.Kind == integrate.KindRegistry {
		return checkRegistry(ctx, w, st, in)
	}
	if in.Kind == integrate.KindModel {
		return checkModel(ctx, st, in, w)
	}
	if in.Kind == integrate.KindGitHub {
		return checkSource(ctx, w, st, in)
	}
	conn, err := integrate.Connect(ctx, in)
	if err != nil {
		return err
	}
	rep, err := integrate.CheckCluster(ctx, conn.Client)
	if err != nil {
		if errors.As(err, new(*kubeclient.CredentialError)) {
			return fmt.Errorf("%w\n(an administrator issues the credential: krino integrate grant %s)", err, in.Name)
		}
		return err
	}
	if asJSON {
		if err := writeJSON(map[string]any{"report": rep, "notes": conn.Notes}); err != nil {
			return err
		}
	} else {
		for _, l := range rep.Summary() {
			fmt.Fprintln(w, l)
		}
		for _, n := range conn.Notes {
			fmt.Fprintln(w, "note:", n)
		}
		fmt.Fprintln(w)
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "\tPERMISSION\tLEVEL\tWHY")
		for _, c := range rep.Checks {
			mark := "✓"
			switch {
			case c.Skipped != "":
				mark = "-"
			case c.Level == integrate.Excess && c.Allowed:
				mark = "!"
			case c.Level == integrate.Excess:
				mark = "✓"
			case !c.Allowed:
				mark = "✗"
			}
			why := c.Why
			if c.Skipped != "" {
				why = c.Skipped
			} else if c.Level == integrate.Excess && !c.Allowed {
				why = "correctly not held: " + why
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", mark, c.Label(), c.Level, why)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	if !rep.Ready() {
		return fmt.Errorf("%s cannot scan yet: apply the grant (krino integrate grant %s) and check again", in.Name, in.Name)
	}
	t := time.Now().UTC()
	in.Checked = &t
	return st.Put(in)
}

// checkRegistry proves a registry credential works without pulling
// anything: the /v2/ endpoint accepts it, or, with a test image set, the
// image's manifest can be read.
func checkRegistry(ctx context.Context, w io.Writer, st integrate.Store, in integrate.Integration) error {
	all, err := st.List()
	if err != nil {
		return err
	}
	kc := integrate.Keychain(ctx, all)
	if img := in.Setting("test_image"); img != "" {
		ref, err := name.ParseReference(img)
		if err != nil {
			return err
		}
		if integrate.RegistryHost(ref.Context().RegistryStr()) != integrate.RegistryHost(in.Endpoint) {
			return errors.New("test image must use this integration’s registry")
		}
		if _, err := remote.Head(ref, remote.WithContext(ctx), remote.WithAuthFromKeychain(kc)); err != nil {
			return fmt.Errorf("%s: cannot read %s with this credential: %w", in.Name, img, err)
		}
		fmt.Fprintf(w, "%s: credential accepted; can read %s (pull access verified)\n", in.Name, img)
	} else {
		host := integrate.RegistryHost(in.Endpoint)
		reg, err := name.NewRegistry(host)
		if err != nil {
			return err
		}
		auth, err := kc.Resolve(reg)
		if err != nil {
			return err
		}
		cfg, err := auth.Authorization()
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/v2/", nil)
		if err != nil || req.URL.User != nil || req.URL.Host != host || req.URL.Path != "/v2/" {
			return errors.New("invalid registry endpoint")
		}
		if cfg.Username != "" {
			req.SetBasicAuth(cfg.Username, cfg.Password)
		} else if cfg.RegistryToken != "" {
			req.Header.Set("Authorization", "Bearer "+cfg.RegistryToken)
		}
		// A redirect is not proof that the configured registry accepted a credential.
		client := http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		if err := resp.Body.Close(); err != nil {
			return err
		}
		switch resp.StatusCode {
		case http.StatusOK:
			fmt.Fprintf(w, "%s: credential accepted by %s\n", in.Name, host)
		case http.StatusUnauthorized:
			fmt.Fprintf(w, "%s: %s uses token authentication, so the credential can only be proven against an image: "+
				"set --set test_image=%s/REPO:TAG and check again\n", in.Name, host, host)
			return errors.New("registry access unverified")
		default:
			return fmt.Errorf("%s: %s answered %s", in.Name, host, resp.Status)
		}
	}
	t := time.Now().UTC()
	in.Checked = &t
	return st.Put(in)
}
