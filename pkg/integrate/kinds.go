package integrate

import (
	"fmt"
	"sort"
	"strings"
)

// spec describes what a kind needs, for validation and help.
type spec struct {
	Summary string
	// Require lists alternatives: each inner slice needs at least one of
	// its keys present (endpoint, a setting, or a secret role).
	Require  [][]string
	Settings map[string]string // name -> meaning
	Secrets  map[string]string // role -> meaning
	Example  string
}

var specs = map[Kind]spec{
	KindKubernetes: {
		Summary: "Any conformant Kubernetes cluster (k3s, RKE2, kind, kubeadm, TKG, Talos, MicroK8s ...), by ServiceAccount token or kubeconfig",
		Require: [][]string{{"endpoint", "kubeconfig"}},
		Settings: map[string]string{
			"ca_file": "PEM CA for the API server (with --endpoint)", "kubeconfig": "path to a kubeconfig (instead of --endpoint)",
			"context": "kubeconfig context", "allow_exec": "true to let a kubeconfig run its exec credential plugin",
			"allow_insecure": "retired, configure ca_file for verified TLS",
		},
		Secrets: map[string]string{"token": "ServiceAccount token (with --endpoint)"},
		Example: "krino integrate add kubernetes lab --endpoint https://api.lab:6443 --set ca_file=lab-ca.pem --secret-stdin token",
	},
	KindOpenShift: {
		Summary: "Red Hat OpenShift 4.x, by ServiceAccount token (or kubeconfig)",
		Require: [][]string{{"endpoint", "kubeconfig"}},
		Settings: map[string]string{
			"ca_file": "PEM CA for https://api.CLUSTER.DOMAIN:6443", "kubeconfig": "path to a kubeconfig", "context": "kubeconfig context",
		},
		Secrets: map[string]string{"token": "token for the krino-reader ServiceAccount (oc create token)"},
		Example: "krino integrate add openshift prod --endpoint https://api.prod.example.com:6443 --set ca_file=ca.pem --secret token=file:/etc/krino/prod.token",
	},
	KindRancher: {
		Summary: "SUSE Rancher: downstream clusters through Rancher's API proxy, with a Rancher API token",
		Require: [][]string{{"endpoint"}, {"cluster"}, {"token"}},
		Settings: map[string]string{
			"cluster": "downstream cluster ID (c-m-xxxxxxxx, c-xxxxx or local); a display name works only with an unscoped API key", "ca_file": "PEM CA for the Rancher server, if private",
		},
		Secrets: map[string]string{"token": "Rancher API token (token-xxxxx:yyyy), ideally scoped to the cluster"}, // #nosec G101 -- Rancher help placeholder, never sent for authentication.
		Example: "krino integrate add rancher rke2-prod --endpoint https://rancher.example.com --set cluster=c-m-abc123 --secret token=env:RANCHER_TOKEN",
	},
	KindEKS: {
		Summary: "Amazon EKS, with IAM credentials (optionally assuming a role); also covers ECR",
		Require: [][]string{{"region"}, {"cluster"}, {"access_key_id"}, {"secret_access_key"}},
		Settings: map[string]string{
			"region": "AWS region", "cluster": "EKS cluster name", "role_arn": "IAM role to assume for the scan",
			"external_id": "ExternalId the role's trust policy requires",
		},
		Secrets: map[string]string{"access_key_id": "AWS access key ID", "secret_access_key": "AWS secret access key", "session_token": "session token, for temporary credentials"}, // #nosec G101 -- AWS role descriptions displayed by Help, no key material.
		Example: "krino integrate add eks prod --set region=us-gov-west-1 --set cluster=prod --set role_arn=arn:aws-us-gov:iam::123456789012:role/krino-scanner \\\n    --secret access_key_id=env:AWS_ACCESS_KEY_ID --secret secret_access_key=env:AWS_SECRET_ACCESS_KEY",
	},
	KindAKS: {
		Summary: "Azure AKS with Microsoft Entra ID, with a service principal; also covers ACR",
		Require: [][]string{{"tenant_id"}, {"client_id"}, {"subscription_id"}, {"resource_group"}, {"cluster"}, {"client_secret"}},
		Settings: map[string]string{
			"tenant_id": "Entra tenant ID", "client_id": "service principal application (client) ID", "subscription_id": "subscription ID",
			"resource_group": "resource group", "cluster": "AKS cluster name",
		},
		Secrets: map[string]string{"client_secret": "service principal client secret"},
		Example: "krino integrate add aks prod --set tenant_id=T --set client_id=C --set subscription_id=S --set resource_group=RG --set cluster=aks-prod --secret client_secret=env:AZURE_CLIENT_SECRET",
	},
	KindGKE: {
		Summary:  "Google GKE, with a service-account key; also covers Artifact Registry and GCR",
		Require:  [][]string{{"project"}, {"location"}, {"cluster"}, {"service_account_key"}},
		Settings: map[string]string{"project": "project ID", "location": "region or zone", "cluster": "cluster name"},
		Secrets:  map[string]string{"service_account_key": "service-account JSON key"},
		Example:  "krino integrate add gke prod --set project=p --set location=europe-west1 --set cluster=c --secret service_account_key=file:/etc/krino/gke.json",
	},
	KindNutanix: {
		Summary: "Nutanix: NKP clusters by kubeconfig or token; NKE clusters through Prism Central",
		Require: [][]string{{"endpoint", "kubeconfig"}},
		Settings: map[string]string{
			"mode": "nkp (default) or nke", "kubeconfig": "NKP: path to a kubeconfig", "context": "kubeconfig context",
			"ca_file": "PEM CA (API server for NKP, Prism Central for NKE)", "cluster": "NKE: cluster name in Prism Central",
			"username": "NKE: Prism Central user",
		},
		Secrets: map[string]string{"token": "NKP: ServiceAccount token", "password": "NKE: Prism Central password"}, // #nosec G101 -- Nutanix credential role descriptions only.
		Example: "krino integrate add nutanix nkp-prod --endpoint https://nkp-api.example:6443 --set ca_file=ca.pem --secret-stdin token",
	},
	KindVSphere: {
		Summary: "VMware vSphere Kubernetes Service (VKS/TKG): Supervisor or workload clusters, with a vCenter SSO account",
		Require: [][]string{{"endpoint"}, {"username"}, {"password"}},
		Settings: map[string]string{
			"username": "vCenter SSO user (user@vsphere.local)", "namespace": "vSphere Namespace of the workload cluster",
			"guest_cluster": "workload cluster name (omit to scan the Supervisor namespace)", "ca_file": "PEM CA for the Supervisor",
		},
		Secrets: map[string]string{"password": "SSO password"},
		Example: "krino integrate add vsphere vks-prod --endpoint https://10.0.0.10 --set username=krino@vsphere.local --set namespace=team-a --set guest_cluster=prod --secret password=env:VSPHERE_PASSWORD",
	},
	KindRegistry: {
		Summary: "A container registry to pull from and to scan: Quay, Red Hat, Harbor, GHCR, GitLab, Docker Hub, Artifactory, ECR, ACR, Artifact Registry or any OCI registry",
		Require: [][]string{{"endpoint"}, {"password", "token", "access_key_id", "client_secret", "service_account_key", "via", "anonymous"}},
		Settings: map[string]string{
			"username":     "registry user (robot account, service account, token name)",
			"test_image":   "an image to prove pull access with",
			"provider":     "how to list repositories: catalog, harbor, dockerhub, ghcr, ecr, gar or list (detected when unset)",
			"repositories": "repositories to scan, comma-separated globs (team/*, payments/**); required for provider list",
			"tags":         "regular expression a tag must match to be scanned (default: every tag)",
			"max_tags":     "newest tags to scan per repository, by version order (default 10)",
			"namespace":    "Docker Hub namespace or GitHub owner (or put it in the endpoint: ghcr.io/acme)",
			"via":          "an eks, aks or gke integration whose credentials reach this ECR, ACR or Artifact Registry",
			"region":       "ECR: AWS region (read from the host when unset)", "role_arn": "ECR: IAM role to assume", "external_id": "ECR: ExternalId for the role",
			"tenant_id": "ACR: Entra tenant", "client_id": "ACR: service principal application ID",
			"ca_file":   "PEM CA for a registry with a private certificate authority",
			"anonymous": "true for a public registry that needs no credential",
		},
		Secrets: map[string]string{ // #nosec G101 -- Registry help descriptions only, values resolved separately.
			"password": "password, robot or access token", "token": "bearer token, when there is no username",
			"access_key_id": "ECR: AWS access key ID", "secret_access_key": "ECR: AWS secret key", "session_token": "ECR: session token",
			"client_secret": "ACR: service principal secret", "service_account_key": "Artifact Registry: service-account JSON key",
		},
		Example: "krino integrate add registry quay --endpoint quay.io/acme --set username='acme+krino' --set repositories='payments/*' --secret password=env:QUAY_ROBOT_TOKEN",
	},
	KindModel: {
		Summary: "An AI model you already have, to explain findings in plain language: the Claude API, OpenAI, Azure OpenAI, or a private model served in the OpenAI format (vLLM, Ollama, OpenShift AI, RHEL AI). Optional: Krino decides everything without it",
		Require: [][]string{{"endpoint", "provider"}},
		Settings: map[string]string{
			"provider":    "anthropic, openai (any OpenAI-compatible server; the default when an endpoint is given) or azure",
			"model":       "model ID, or the deployment name on Azure (anthropic defaults to claude-opus-5-6)",
			"ca_file":     "PEM CA for an endpoint with a private certificate authority",
			"allow_http":  "true to allow an unencrypted connection to a model that is not on this machine",
			"api_version": "azure: API version (default 2024-10-21)",
			"effort":      "anthropic: how hard the model thinks: low, medium (default), high, xhigh or max",
			"fallback":    "anthropic: off to stop a declined request being answered by Anthropic's default substitute model",
			"send_names":  "true to include image and workload names in what is sent (default: replaced with neutral labels)",
			"max":         "how many vulnerabilities to ask about per report, most urgent first (default 20)",
		},
		Secrets: map[string]string{"api_key": "the API key (not needed for a private model that requires none)"},
		Example: "krino integrate add model claude --set provider=anthropic --secret api_key=env:ANTHROPIC_API_KEY\n" +
			"       krino integrate add model local --endpoint http://localhost:11434/v1 --set model=llama3.3",
	},
	KindGitHub: {
		Summary: "A source repository on GitHub, where Krino proposes library updates as a pull request for people to review. Krino changes version numbers only, and never merges",
		Require: [][]string{{"repository"}, {"files"}, {"token"}},
		Settings: map[string]string{
			"repository":  "the repository, as owner/name",
			"files":       "the dependency files in it that Krino may change, separated by commas: requirements.txt, pyproject.toml, package.json, pom.xml, build.gradle, go.mod",
			"base_branch": "the branch pull requests are opened against (default: the repository's default branch)",
			"draft":       "true to open pull requests as drafts",
			"ca_file":     "PEM CA for a GitHub Enterprise server with a private certificate authority",
		},
		Secrets: map[string]string{"token": "token for that one repository and no other (a fine-grained token), with Contents and Pull requests set to read and write"},
		Example: "krino integrate add github shop --set repository=acme/shop --set files=requirements.txt,web/package.json --secret token=env:GITHUB_TOKEN\n" +
			"       (GitHub Enterprise: add --endpoint https://github.example.com/api/v3)",
	},
}

// Help describes a kind for krino integrate kinds.
func Help(k Kind) string {
	s := specs[k]
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n  %s\n", k, s.Summary)
	keys := func(m map[string]string) []string {
		var out []string
		for x := range m {
			out = append(out, x)
		}
		sort.Strings(out)
		return out
	}
	for _, x := range keys(s.Settings) {
		fmt.Fprintf(&b, "    --set %-18s %s\n", x+"=", s.Settings[x])
	}
	for _, x := range keys(s.Secrets) {
		fmt.Fprintf(&b, "    --secret %-15s %s\n", x+"=", s.Secrets[x])
	}
	if s.Example != "" {
		fmt.Fprintf(&b, "  e.g. %s\n", s.Example)
	}
	return b.String()
}
