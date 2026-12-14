package integrate

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/radmike78/scanner/pkg/kubeclient"
)

// Endpoints are the cloud API base URLs. Variables so tests can point them
// at local servers; never changed in normal use.
var (
	awsEndpoint = func(service, region string) string {
		if service == "ecr" {
			return "https://api.ecr." + region + ".amazonaws.com"
		}
		return "https://" + service + "." + region + ".amazonaws.com"
	}
	entraLogin     = "https://login.microsoftonline.com"
	armBase        = "https://management.azure.com"
	googleTokenURL = "https://oauth2.googleapis.com/token" // #nosec G101 -- Public Google token endpoint URL, no credentials.
	gkeBase        = "https://container.googleapis.com"
	cloudHTTP      = &http.Client{Timeout: 30 * time.Second}
	now            = time.Now
)

// Notes are things a connection learned that the operator should know:
// facts about the platform's configuration that bear on security.
type Notes []string

func readBody(resp *http.Response) ([]byte, error) {
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, 16<<20))
}

func httpErr(what string, resp *http.Response, body []byte) error {
	msg := strings.TrimSpace(string(body))
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return fmt.Errorf("%s: HTTP %d: %s", what, resp.StatusCode, msg)
}

// ---------------------------------------------------------------- AWS

func awsCredentials(ctx context.Context, in Integration) (AWSCredentials, error) {
	var c AWSCredentials
	var err error
	if c.AccessKeyID, err = in.Secret("access_key_id"); err != nil {
		return c, err
	}
	if c.SecretAccessKey, err = in.Secret("secret_access_key"); err != nil {
		return c, err
	}
	if _, ok := in.Secrets["session_token"]; ok {
		if c.SessionToken, err = in.Secret("session_token"); err != nil {
			return c, err
		}
	}
	if role := in.Setting("role_arn"); role != "" {
		return assumeRole(ctx, c, in.Setting("region"), role, in.Setting("external_id"))
	}
	return c, nil
}

// assumeRole exchanges credentials for a role's temporary credentials,
// through STS's Query API.
func assumeRole(ctx context.Context, base AWSCredentials, region, roleARN, externalID string) (AWSCredentials, error) {
	form := url.Values{"Action": {"AssumeRole"}, "Version": {"2011-06-15"}, "RoleArn": {roleARN},
		"RoleSessionName": {"krino-scan"}, "DurationSeconds": {"3600"}}
	if externalID != "" {
		form.Set("ExternalId", externalID)
	}
	body := []byte(form.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, awsEndpoint("sts", region)+"/", bytes.NewReader(body))
	if err != nil {
		return AWSCredentials{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	signAWS(req, body, base, region, "sts", now())
	resp, err := cloudHTTP.Do(req)
	if err != nil {
		return AWSCredentials{}, err
	}
	raw, err := readBody(resp)
	if err != nil {
		return AWSCredentials{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return AWSCredentials{}, httpErr("sts:AssumeRole "+roleARN, resp, raw)
	}
	var out struct {
		Result struct {
			Credentials struct {
				AccessKeyID     string `xml:"AccessKeyId"`
				SecretAccessKey string `xml:"SecretAccessKey"`
				SessionToken    string `xml:"SessionToken"`
			} `xml:"Credentials"`
		} `xml:"AssumeRoleResult"`
	}
	if err := xml.Unmarshal(raw, &out); err != nil {
		return AWSCredentials{}, fmt.Errorf("sts:AssumeRole response: %w", err)
	}
	c := out.Result.Credentials
	return AWSCredentials{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken}, nil
}

// eksToken builds the bearer token EKS accepts: a presigned STS
// GetCallerIdentity URL that names the cluster in a signed header, base64url
// encoded without padding, prefixed "k8s-aws-v1.". The API server's
// authenticator replays it to STS to learn who is calling. It is valid for
// 15 minutes from signing whatever X-Amz-Expires says; it is reused for 14.
func eksToken(cred AWSCredentials, region, cluster string, t time.Time) (string, time.Time) {
	u, _ := url.Parse(awsEndpoint("sts", region) + "/?Action=GetCallerIdentity&Version=2011-06-15")
	signed := presignAWS(u, map[string]string{"x-k8s-aws-id": cluster}, cred, region, "sts", 60*time.Second, t)
	return "k8s-aws-v1." + base64.RawURLEncoding.EncodeToString([]byte(signed)), t.Add(14 * time.Minute)
}

func eksClient(ctx context.Context, in Integration) (*kubeclient.Client, Notes, error) {
	region, cluster := in.Setting("region"), in.Setting("cluster")
	cred, err := awsCredentials(ctx, in)
	if err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, awsEndpoint("eks", region)+"/clusters/"+url.PathEscape(cluster), nil)
	if err != nil {
		return nil, nil, err
	}
	signAWS(req, nil, cred, region, "eks", now())
	resp, err := cloudHTTP.Do(req)
	if err != nil {
		return nil, nil, err
	}
	raw, err := readBody(resp)
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, httpErr("eks:DescribeCluster "+cluster+" (the principal needs eks:DescribeCluster)", resp, raw)
	}
	var dc struct {
		Cluster struct {
			Endpoint             string `json:"endpoint"`
			Status               string `json:"status"`
			Version              string `json:"version"`
			CertificateAuthority struct {
				Data string `json:"data"`
			} `json:"certificateAuthority"`
			AccessConfig struct {
				AuthenticationMode                      string `json:"authenticationMode"`
				BootstrapClusterCreatorAdminPermissions bool   `json:"bootstrapClusterCreatorAdminPermissions"`
			} `json:"accessConfig"`
			ResourcesVpcConfig struct {
				EndpointPublicAccess bool     `json:"endpointPublicAccess"`
				PublicAccessCidrs    []string `json:"publicAccessCidrs"`
			} `json:"resourcesVpcConfig"`
		} `json:"cluster"`
	}
	if err := json.Unmarshal(raw, &dc); err != nil {
		return nil, nil, err
	}
	c := dc.Cluster
	if c.Status != "ACTIVE" || c.Endpoint == "" {
		return nil, nil, fmt.Errorf("EKS cluster %s is %s, not ACTIVE", cluster, c.Status)
	}
	ca, err := base64.StdEncoding.DecodeString(c.CertificateAuthority.Data)
	if err != nil {
		return nil, nil, fmt.Errorf("cluster CA: %w", err)
	}
	var notes Notes
	if c.AccessConfig.AuthenticationMode == "CONFIG_MAP" {
		notes = append(notes, "this cluster authenticates only through the aws-auth ConfigMap; access entries (krino integrate grant) need authentication mode API_AND_CONFIG_MAP or API")
	}
	if c.ResourcesVpcConfig.EndpointPublicAccess {
		for _, cidr := range c.ResourcesVpcConfig.PublicAccessCidrs {
			if cidr == "0.0.0.0/0" {
				notes = append(notes, "the cluster's API endpoint is open to the whole internet (public access CIDR 0.0.0.0/0)")
			}
		}
	}
	client, err := kubeclient.New(kubeclient.Config{
		Server: c.Endpoint, CAData: ca,
		Describe: "IAM principal " + cred.AccessKeyID[:min(4, len(cred.AccessKeyID))] + "… via EKS token",
		TokenSource: func(context.Context) (string, time.Time, error) {
			tok, exp := eksToken(cred, region, cluster, now())
			return tok, exp, nil
		},
	})
	return client, notes, err
}

// ecrHost recognises an ECR private registry, from the credential helper's
// own pattern: account, optional FIPS, region.
var ecrHost = regexp.MustCompile(`^(\d{12})\.dkr[\.\-]ecr(\-fips)?\.([a-zA-Z0-9][a-zA-Z0-9-_]*)\.(amazonaws\.(?:com(?:\.cn)?|eu)|on\.(?:aws|amazonwebservices\.com\.cn)|sc2s\.sgov\.gov|c2s\.ic\.gov|cloud\.adc-e\.uk|csp\.hci\.ic\.gov)$`)

// ecrAuth gets registry credentials for an ECR host, in the host's region.
func ecrAuth(ctx context.Context, in Integration, host string) (string, string, error) {
	m := ecrHost.FindStringSubmatch(host)
	if m == nil {
		return "", "", fmt.Errorf("%s is not an ECR registry", host)
	}
	cred, err := awsCredentials(ctx, in)
	if err != nil {
		return "", "", err
	}
	region := m[3]
	body := []byte("{}")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, awsEndpoint("ecr", region)+"/", bytes.NewReader(body))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken")
	signAWS(req, body, cred, region, "ecr", now())
	resp, err := cloudHTTP.Do(req)
	if err != nil {
		return "", "", err
	}
	raw, err := readBody(resp)
	if err != nil {
		return "", "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", httpErr("ecr:GetAuthorizationToken (the principal needs AmazonEC2ContainerRegistryPullOnly or equivalent)", resp, raw)
	}
	var out struct {
		AuthorizationData []struct {
			AuthorizationToken string `json:"authorizationToken"`
		} `json:"authorizationData"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.AuthorizationData) == 0 {
		return "", "", fmt.Errorf("ecr:GetAuthorizationToken returned no token")
	}
	dec, err := base64.StdEncoding.DecodeString(out.AuthorizationData[0].AuthorizationToken)
	if err != nil {
		return "", "", err
	}
	user, pass, ok := strings.Cut(string(dec), ":")
	if !ok {
		return "", "", errors.New("ECR token is not user:password")
	}
	return user, pass, nil
}

// ---------------------------------------------------------------- Azure

// aksServerApp is the AKS Entra server application, the same in every
// tenant; a token for it is what the API server accepts.
const aksServerApp = "6dae42f8-4368-4678-94ff-3960e28e3630"

// entraToken is a service principal's client-credentials token.
func entraToken(ctx context.Context, in Integration, scope string) (string, time.Time, error) {
	secret, err := in.Secret("client_secret")
	if err != nil {
		return "", time.Time{}, err
	}
	form := url.Values{"client_id": {in.Setting("client_id")}, "client_secret": {secret},
		"grant_type": {"client_credentials"}, "scope": {scope}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		entraLogin+"/"+url.PathEscape(in.Setting("tenant_id"))+"/oauth2/v2.0/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := cloudHTTP.Do(req)
	if err != nil {
		return "", time.Time{}, err
	}
	raw, err := readBody(resp)
	if err != nil {
		return "", time.Time{}, err
	}
	var out struct {
		AccessToken      string `json:"access_token"`
		ExpiresIn        int    `json:"expires_in"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	_ = json.Unmarshal(raw, &out)
	if resp.StatusCode != http.StatusOK || out.AccessToken == "" {
		if out.Error != "" {
			return "", time.Time{}, fmt.Errorf("Entra ID token for %s: %s: %s", scope, out.Error, firstLine(out.ErrorDescription))
		}
		return "", time.Time{}, httpErr("Entra ID token", resp, raw)
	}
	return out.AccessToken, now().Add(time.Duration(out.ExpiresIn) * time.Second), nil
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

const aksAPIVersion = "2026-09-01"

func aksClient(ctx context.Context, in Integration) (*kubeclient.Client, Notes, error) {
	arm, _, err := entraToken(ctx, in, "https://management.azure.com/.default")
	if err != nil {
		return nil, nil, err
	}
	base := fmt.Sprintf("%s/subscriptions/%s/resourceGroups/%s/providers/Microsoft.ContainerService/managedClusters/%s",
		armBase, url.PathEscape(in.Setting("subscription_id")), url.PathEscape(in.Setting("resource_group")), url.PathEscape(in.Setting("cluster")))
	armDo := func(method, u string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, method, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+arm)
		resp, err := cloudHTTP.Do(req)
		if err != nil {
			return nil, err
		}
		raw, err := readBody(resp)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode/100 != 2 {
			return nil, httpErr(method+" "+strings.TrimPrefix(u, armBase), resp, raw)
		}
		return raw, nil
	}
	raw, err := armDo(http.MethodGet, base+"?api-version="+aksAPIVersion)
	if err != nil {
		return nil, nil, fmt.Errorf("reading the AKS cluster (needs Azure Kubernetes Service Cluster User Role): %w", err)
	}
	var mc struct {
		Properties struct {
			AADProfile *struct {
				Managed         bool   `json:"managed"`
				EnableAzureRBAC bool   `json:"enableAzureRBAC"`
				TenantID        string `json:"tenantID"`
			} `json:"aadProfile"`
			DisableLocalAccounts bool `json:"disableLocalAccounts"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &mc); err != nil {
		return nil, nil, err
	}
	var notes Notes
	if !mc.Properties.DisableLocalAccounts {
		notes = append(notes, "local accounts are enabled: a static cluster-admin credential exists that bypasses Entra ID and is not auditable (az aks update --disable-local-accounts)")
	}
	raw, err = armDo(http.MethodPost, base+"/listClusterUserCredential?api-version="+aksAPIVersion+"&format=exec")
	if err != nil {
		return nil, nil, fmt.Errorf("listClusterUserCredential (needs Azure Kubernetes Service Cluster User Role): %w", err)
	}
	var cred struct {
		Kubeconfigs []struct {
			Value string `json:"value"`
		} `json:"kubeconfigs"`
	}
	if err := json.Unmarshal(raw, &cred); err != nil || len(cred.Kubeconfigs) == 0 {
		return nil, nil, errors.New("listClusterUserCredential returned no kubeconfig")
	}
	kc, err := base64.StdEncoding.DecodeString(cred.Kubeconfigs[0].Value)
	if err != nil {
		return nil, nil, err
	}
	// Read the server and CA. The user entry decides how to authenticate:
	// an Entra cluster names kubelogin, which Krino replaces with its own
	// token request; a cluster without Entra hands out a static credential.
	cfg, err := kubeclient.ParseKubeconfig(kc, "", kubeclient.LoadOptions{AllowExec: true})
	if err != nil {
		return nil, nil, err
	}
	if mc.Properties.AADProfile == nil || cfg.Token != "" || len(cfg.CertData) > 0 {
		// Microsoft: on clusters without Entra ID the clusterUser credential
		// has the same effect as clusterAdmin. A read-only scanner must not
		// hold that, so it is refused rather than used.
		return nil, notes, errors.New("this AKS cluster does not use Microsoft Entra ID: its user credential is a static admin-equivalent certificate, " +
			"which a read-only scanner must not hold. Enable managed Entra integration (az aks update --enable-aad), or connect with a kubeconfig for a least-privilege ServiceAccount (kind kubernetes)")
	}
	server := serverID(kc)
	return mustClient(kubeclient.Config{
		Server: cfg.Server, CAData: cfg.CAData,
		Describe: "Entra service principal " + in.Setting("client_id"),
		TokenSource: func(ctx context.Context) (string, time.Time, error) {
			return entraToken(ctx, in, server+"/.default")
		},
	}, notes)
}

func mustClient(cfg kubeclient.Config, notes Notes) (*kubeclient.Client, Notes, error) {
	c, err := kubeclient.New(cfg)
	return c, notes, err
}

// serverID reads --server-id from a kubelogin exec entry, defaulting to the
// AKS server application.
func serverID(kubeconfig []byte) string {
	var kc struct {
		Users []struct {
			User struct {
				Exec *struct {
					Args []string `json:"args"`
				} `json:"exec"`
			} `json:"user"`
		} `json:"users"`
	}
	if yaml.Unmarshal(kubeconfig, &kc) == nil {
		for _, u := range kc.Users {
			if u.User.Exec == nil {
				continue
			}
			args := u.User.Exec.Args
			for i, a := range args {
				if a == "--server-id" && i+1 < len(args) {
					return args[i+1]
				}
				if v, ok := strings.CutPrefix(a, "--server-id="); ok {
					return v
				}
			}
		}
	}
	return aksServerApp
}

var acrHost = regexp.MustCompile(`^[a-z0-9]{5,50}\.azurecr\.(io|us|cn)$`)

// acrAuth exchanges an Entra token for an ACR refresh token, used as a
// password with the all-zero username that marks it as one.
func acrAuth(ctx context.Context, in Integration, host string) (string, string, error) {
	if !acrHost.MatchString(host) {
		return "", "", fmt.Errorf("%s is not an Azure Container Registry", host)
	}
	tok, _, err := entraToken(ctx, in, "https://containerregistry.azure.net/.default")
	if err != nil {
		return "", "", err
	}
	form := url.Values{"grant_type": {"access_token"}, "service": {host}, "tenant": {in.Setting("tenant_id")}, "access_token": {tok}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, acrBase(host)+"/oauth2/exchange", strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := cloudHTTP.Do(req)
	if err != nil {
		return "", "", err
	}
	raw, err := readBody(resp)
	if err != nil {
		return "", "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", httpErr("ACR token exchange (the service principal needs AcrPull, or Container Registry Repository Reader on ABAC registries)", resp, raw)
	}
	var out struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.RefreshToken == "" {
		return "", "", errors.New("ACR token exchange returned no refresh token")
	}
	return "00000000-0000-0000-0000-000000000000", out.RefreshToken, nil
}

var acrBase = func(host string) string { return "https://" + host }

// ---------------------------------------------------------------- Google

type gcpKey struct {
	ClientEmail  string `json:"client_email"`
	PrivateKey   string `json:"private_key"`
	PrivateKeyID string `json:"private_key_id"`
	ProjectID    string `json:"project_id"`
}

// googleToken exchanges a service-account key for an access token with the
// JWT bearer grant.
func googleToken(ctx context.Context, in Integration) (string, time.Time, error) {
	rawKey, err := in.Secret("service_account_key")
	if err != nil {
		return "", time.Time{}, err
	}
	var key gcpKey
	if err := json.Unmarshal([]byte(rawKey), &key); err != nil {
		return "", time.Time{}, fmt.Errorf("service account key is not JSON: %w", err)
	}
	block, _ := pem.Decode([]byte(key.PrivateKey))
	if block == nil {
		return "", time.Time{}, errors.New("service account key has no private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return "", time.Time{}, err
	}
	rsaKey, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return "", time.Time{}, errors.New("service account key is not RSA")
	}
	t := now()
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	unsigned := enc(map[string]string{"alg": "RS256", "typ": "JWT", "kid": key.PrivateKeyID}) + "." +
		enc(map[string]any{"iss": key.ClientEmail, "scope": "https://www.googleapis.com/auth/cloud-platform",
			"aud": googleTokenURL, "iat": t.Unix(), "exp": t.Add(time.Hour).Unix()})
	sum := sha256.Sum256([]byte(unsigned))
	sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, sum[:])
	if err != nil {
		return "", time.Time{}, err
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion": {unsigned + "." + base64.RawURLEncoding.EncodeToString(sig)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, googleTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := cloudHTTP.Do(req)
	if err != nil {
		return "", time.Time{}, err
	}
	raw, err := readBody(resp)
	if err != nil {
		return "", time.Time{}, err
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &out) != nil || out.AccessToken == "" {
		return "", time.Time{}, httpErr("Google token", resp, raw)
	}
	return out.AccessToken, t.Add(time.Duration(out.ExpiresIn) * time.Second), nil
}

func gkeClient(ctx context.Context, in Integration) (*kubeclient.Client, Notes, error) {
	tok, _, err := googleToken(ctx, in)
	if err != nil {
		return nil, nil, err
	}
	u := fmt.Sprintf("%s/v1/projects/%s/locations/%s/clusters/%s", gkeBase,
		url.PathEscape(in.Setting("project")), url.PathEscape(in.Setting("location")), url.PathEscape(in.Setting("cluster")))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := cloudHTTP.Do(req)
	if err != nil {
		return nil, nil, err
	}
	raw, err := readBody(resp)
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, httpErr("reading the GKE cluster (needs roles/container.clusterViewer)", resp, raw)
	}
	var gc struct {
		Endpoint   string `json:"endpoint"`
		MasterAuth struct {
			ClusterCaCertificate string `json:"clusterCaCertificate"`
		} `json:"masterAuth"`
	}
	if err := json.Unmarshal(raw, &gc); err != nil {
		return nil, nil, err
	}
	ca, err := base64.StdEncoding.DecodeString(gc.MasterAuth.ClusterCaCertificate)
	if err != nil {
		return nil, nil, err
	}
	return mustClient(kubeclient.Config{
		Server: "https://" + gc.Endpoint, CAData: ca, Describe: "Google service account",
		TokenSource: func(ctx context.Context) (string, time.Time, error) { return googleToken(ctx, in) },
	}, nil)
}

var garHost = regexp.MustCompile(`^([a-z0-9-]+-docker\.pkg\.dev|([a-z]+\.)?gcr\.io)$`)
