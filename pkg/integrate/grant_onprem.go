package integrate

import (
	"fmt"
	"strings"
)

// platformGrant covers platforms whose identities are not Kubernetes
// ServiceAccounts: Rancher users and vCenter SSO users.
func platformGrant(in Integration, opt GrantOptions) string {
	var b strings.Builder
	switch in.Kind {
	case KindRancher:
		user := opt.Principal
		if user == "" {
			user = "u-xxxxx"
		}
		cluster := in.Setting("cluster")
		if cluster == "" {
			cluster = "c-xxxxx"
		}
		fmt.Fprintf(&b, `# Rancher proxies every request to the downstream cluster as the token's
# user, so access is a Rancher role, not an in-cluster binding.
#
# 1. Create a local Rancher user for Krino (Users & Authentication > Users),
#    with only the global role "User Base" (login only). Not "Standard User"
#    (it can create clusters) and never "Administrator".
#
# 2. Give it a read-only role on each cluster to scan. Apply against the
#    Rancher management (local) cluster as a Rancher administrator; the user
#    ID (%[1]s) is on the user's detail page:
#      kubectl apply -f -
apiVersion: management.cattle.io/v3
kind: RoleTemplate
metadata:
  name: krino-reader
displayName: Krino read-only
context: cluster
rules:
`, user)
		b.WriteString(indentRules(opt.IncludeRBAC))
		fmt.Fprintf(&b, `---
apiVersion: management.cattle.io/v3
kind: ClusterRoleTemplateBinding
metadata:
  name: krino-reader
  namespace: %[1]s
clusterName: %[1]s
roleTemplateName: krino-reader
userName: %[2]s
# Repeat the ClusterRoleTemplateBinding for each cluster. Built-in
# alternatives without Secrets: "View All Projects" plus "View Nodes" (no
# RBAC read). Never "Cluster Owner": it is */*/* and includes Secrets.
#
# 3. Log in as that user and create an API key (avatar > Account & API Keys >
#    Create API Key). Scope it to the cluster and set an expiry; Rancher
#    caps it at auth-token-max-ttl-minutes. Copy the Bearer Token
#    (token-xxxxx:yyyy, or ext/token-xxxxx:yyyy on Rancher 2.12+) once:
#      krino integrate add rancher %[3]s --endpoint %[4]s --set cluster=%[1]s --secret-stdin token
#
# Revoke: delete the API key (or the user) in Rancher, and
#   kubectl -n %[1]s delete clusterroletemplatebinding krino-reader
`, cluster, user, in.Name, endpointOr(in, "https://rancher.example.com"))

	case KindVSphere:
		user := opt.Principal
		if user == "" {
			user = in.Setting("username")
		}
		if user == "" {
			user = "krino@vsphere.local"
		}
		ns := in.Setting("namespace")
		fmt.Fprintf(&b, `# Krino logs in as the vCenter SSO user %[1]s.
#
# 1. vCenter: give that user "Can view" on vSphere Namespace %[2]q
#    (Workload Management > Namespaces > %[2]s > Permissions). Can view lets it
#    log in and see the namespace's clusters. It creates no binding inside
#    them. Do not use "Can edit" or "Owner": they bind admin-level roles.
#
`, user, ns)
		if in.Setting("guest_cluster") != "" {
			fmt.Fprintf(&b, "# 2. Inside workload cluster %s (kubectl apply -f - as its administrator),\n#    bind krino-reader to the SSO identity. SSO subjects carry the sso: prefix:\n", in.Setting("guest_cluster"))
		} else {
			b.WriteString("# 2. On the Supervisor, Can view already gives read access inside the\n#    namespace; for a workload cluster set guest_cluster and bind\n#    krino-reader there (kubectl apply -f - as its administrator):\n")
		}
		b.WriteString(ReaderClusterRole(opt.IncludeRBAC))
		b.WriteString(subjectBinding("User", "sso:"+user))
		fmt.Fprintf(&b, `
# To avoid storing an SSO password at all, create a ServiceAccount in the
# workload cluster instead and add it as kind kubernetes:
#   krino integrate grant <a kubernetes integration>
#
# Revoke: remove the user's permission on the namespace in vCenter, and
#   kubectl delete clusterrolebinding krino-reader
`)
	}
	return b.String()
}

// registryGrant explains how to make a pull-only credential on the common
// registries. Krino needs to read manifests, configs and layers; nothing
// else.
func registryGrant(in Integration) string {
	host := strings.ToLower(RegistryHost(in.Endpoint))
	var b strings.Builder
	b.WriteString("# Krino needs pull (read) access only. Make a credential that can do\n# nothing else:\n#\n")
	switch {
	case host == "quay.io" || strings.Contains(host, "quay"):
		b.WriteString(`# Quay: Organization > Robot Accounts > Create. Grant "Read" on each
# repository. The username is ORG+NAME; the token is the password.
#   krino integrate add registry ` + in.Name + ` --endpoint ` + host + ` --set username='ORG+krino' --secret-stdin password
`)
	case host == "registry.redhat.io" || host == "registry.connect.redhat.com":
		b.WriteString(`# Red Hat: create a registry service account at
# https://access.redhat.com/terms-based-registry/. The username has the form
# 12345678|krino; the token is the password. It can only pull.
# Do not use the cluster's global pull secret (openshift-config/pull-secret):
# it holds every registry credential the cluster has, plus telemetry tokens.
`)
	case host == "ghcr.io":
		b.WriteString(`# GitHub: a classic personal access token with only read:packages (GitHub
# Packages does not accept fine-grained tokens). Username is the GitHub user.
`)
	case host == "docker.io" || host == "index.docker.io" || host == "registry-1.docker.io":
		b.WriteString(`# Docker Hub: Account settings > Personal access tokens, access
# "Read-only" (or "Public Repo Read-only"), with an expiry. Username is the
# Docker ID. Organizations: an organization access token scoped to the
# repositories, with the organization name as username.
`)
	case strings.Contains(host, "gitlab"):
		b.WriteString(`# GitLab: Settings > Repository > Deploy tokens, scope read_registry only.
# Username gitlab+deploy-token-N (or the name you set).
`)
	case strings.Contains(host, "jfrog") || strings.Contains(host, "artifactory"):
		b.WriteString(`# Artifactory: a user or group with a read-only permission target on the
# Docker repositories, and an access token for it (with expires_in).
`)
	default:
		b.WriteString(`# Harbor: Project > Robot Accounts > New, permission "Pull Repository"
# only, with an expiry. Username robot$PROJECT+NAME (the prefix is
# configurable); the secret is the password.
#
# Other registries: a read-only or pull-only robot, deploy or service
# account token. Avoid a person's password and anything that can push.
`)
	}
	fmt.Fprintf(&b, `#
# Then: krino integrate add registry %s --endpoint %s --set username=USER --secret-stdin password
#       krino integrate check %s   (set test_image=REPO:TAG to prove pull access)
`, in.Name, host, in.Name)
	return b.String()
}

// indentRules renders krino-reader's rules for embedding in a Rancher
// RoleTemplate, which takes the same rule shape as a ClusterRole.
func indentRules(includeRBAC bool) string {
	role := ReaderClusterRole(includeRBAC)
	i := strings.Index(role, "rules:\n")
	if i < 0 {
		return ""
	}
	rest := role[i+len("rules:\n"):]
	if j := strings.Index(rest, "\n---"); j >= 0 {
		rest = rest[:j+1]
	}
	return rest
}

func endpointOr(in Integration, def string) string {
	if in.Endpoint != "" {
		return in.Endpoint
	}
	return def
}
