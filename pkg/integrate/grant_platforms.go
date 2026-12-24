package integrate

import (
	"fmt"
	"strings"
)

// GrantOptions tailor the grant text.
type GrantOptions struct {
	// IncludeRBAC adds read access to RBAC objects (blast radius).
	IncludeRBAC bool
	// Principal is the platform identity to bind, when known: an IAM role
	// ARN, an Entra object ID, a Google service account email, an SSO user.
	Principal string
}

// Grant returns the steps an administrator runs to give an integration's
// identity exactly what a scan needs. Krino never runs them: it holds no
// permission to create roles or bindings, by design, and only an
// administrator can extend what it may see.
func Grant(in Integration, opt GrantOptions) string {
	var b strings.Builder
	p := opt.Principal
	switch in.Kind {
	case KindKubernetes, KindOpenShift, KindNutanix:
		b.WriteString("# Apply as a cluster administrator:\n#   kubectl apply -f -   (oc apply -f - on OpenShift)\n")
		b.WriteString(ServiceAccountGrant(opt.IncludeRBAC))
		b.WriteString(`
# Then issue the ServiceAccount a token and give it to Krino. Short-lived
# tokens are safer; rotate by re-running this before it expires:
#   kubectl create token krino-reader -n krino-system --duration=24h > ~/.config/krino/secrets/` + in.Name + `.token
#   chmod 600 ~/.config/krino/secrets/` + in.Name + `.token
# The API server caps --duration (often at 24h or 48h). For an unattended
# scanner that cannot rotate, a long-lived token Secret is the documented
# alternative:
#   kubectl -n krino-system apply -f - <<'EOT'
#   apiVersion: v1
#   kind: Secret
#   metadata: {name: krino-reader-token, annotations: {kubernetes.io/service-account.name: krino-reader}}
#   type: kubernetes.io/service-account-token
#   EOT
`)
		if in.Kind == KindOpenShift {
			b.WriteString(`#
# OpenShift note: do not use the built-in cluster-reader role instead. It is
# broader than a scan needs. To bind with oc rather than the manifest above:
#   oc adm policy add-cluster-role-to-user krino-reader -z krino-reader -n krino-system
`)
		}
		b.WriteString("#\n# Revoke: kubectl delete clusterrolebinding krino-reader; kubectl delete namespace krino-system\n")

	case KindEKS:
		cluster, region := in.Setting("cluster"), in.Setting("region")
		if p == "" {
			p = "arn:aws:iam::ACCOUNT:role/krino-scanner"
		}
		fmt.Fprintf(&b, `# 1. IAM: the scanner identity (%s) needs only these. AmazonEC2ContainerRegistryPullOnly
#    also allows BatchImportUpstreamImage (a pull can fill a pull-through cache);
#    for strictly read-only pulls use the inline ECR statement below instead.
cat > krino-scanner-policy.json <<'EOT'
{"Version": "2012-10-17", "Statement": [
  {"Effect": "Allow", "Action": ["eks:DescribeCluster", "eks:ListClusters"], "Resource": "*"},
  {"Effect": "Allow", "Action": ["ecr:GetAuthorizationToken"], "Resource": "*"},
  {"Effect": "Allow", "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"], "Resource": "arn:aws:ecr:*:ACCOUNT:repository/*"}
]}
EOT
aws iam put-role-policy --role-name krino-scanner --policy-name krino-scanner --policy-document file://krino-scanner-policy.json

# 2. Kubernetes: an access entry mapping that identity to the krino-readers
#    group. (The cluster's authentication mode must be API or
#    API_AND_CONFIG_MAP.) Do not associate AmazonEKSAdminViewPolicy: it
#    includes Secrets. AmazonEKSViewPolicy alone cannot read RBAC.
aws eks create-access-entry --region %s --cluster-name %s --principal-arn %s \
  --type STANDARD --kubernetes-groups krino-readers

# 3. Kubernetes RBAC for that group (kubectl apply -f - as a cluster admin):
`, p, region, cluster, p)
		b.WriteString(ReaderClusterRole(opt.IncludeRBAC))
		b.WriteString(subjectBinding("Group", "krino-readers"))
		fmt.Fprintf(&b, "\n# Revoke: aws eks delete-access-entry --region %s --cluster-name %s --principal-arn %s\n", region, cluster, p)

	case KindAKS:
		if p == "" {
			p = "<service principal OBJECT id: az ad sp show --id " + in.Setting("client_id") + " --query id -o tsv>"
		}
		fmt.Fprintf(&b, `# The cluster must use Microsoft Entra ID. Krino refuses clusters without it:
# their "user" credential is a static admin-equivalent certificate.
SP_OID=$(az ad sp show --id %s --query id -o tsv)
AKS_ID=$(az aks show -g %s -n %s --query id -o tsv)

# 1. Lets Krino fetch the cluster's address and CA. (Never grant
#    Azure Kubernetes Service Cluster Admin Role: it returns a static admin
#    credential that bypasses Entra ID.)
az role assignment create --assignee-object-id $SP_OID --assignee-principal-type ServicePrincipal \
  --role "Azure Kubernetes Service Cluster User Role" --scope $AKS_ID

# 2a. Clusters using Azure RBAC for Kubernetes authorization: the built-in
#     reader (no Secrets; it also cannot read RBAC objects, so the blast-
#     radius section of the plan will be missing).
az role assignment create --assignee-object-id $SP_OID --assignee-principal-type ServicePrincipal \
  --role "Azure Kubernetes Service RBAC Reader" --scope $AKS_ID

# 2b. Clusters using Kubernetes RBAC with Entra ID: bind krino-reader to the
#     service principal's object ID (kubectl apply -f - as a cluster admin):
`, in.Setting("client_id"), in.Setting("resource_group"), in.Setting("cluster"))
		b.WriteString(ReaderClusterRole(opt.IncludeRBAC))
		b.WriteString(subjectBinding("User", p))
		b.WriteString(`
# 3. Registries: AcrPull on each ACR (or, on registries in RBAC+ABAC mode,
#    "Container Registry Repository Reader"):
#   az role assignment create --assignee-object-id $SP_OID --assignee-principal-type ServicePrincipal \
#     --role AcrPull --scope $(az acr show -n REGISTRY --query id -o tsv)
#
# Revoke: az role assignment delete --assignee $SP_OID --scope $AKS_ID
`)

	case KindGKE:
		if p == "" {
			p = "krino-scanner@" + in.Setting("project") + ".iam.gserviceaccount.com"
		}
		fmt.Fprintf(&b, `# 1. Lets Krino read the cluster's address and CA, and nothing inside it:
gcloud projects add-iam-policy-binding %s --member=serviceAccount:%s --role=roles/container.clusterViewer
# 2. Registries, per repository:
#   gcloud artifacts repositories add-iam-policy-binding REPO --location=LOCATION \
#     --member=serviceAccount:%s --role=roles/artifactregistry.reader
# 3. Inside the cluster, krino-reader bound to the service account
#    (kubectl apply -f - as a cluster admin). Prefer this to the broader
#    roles/container.viewer.
`, in.Setting("project"), p, p)
		b.WriteString(ReaderClusterRole(opt.IncludeRBAC))
		b.WriteString(subjectBinding("User", p))
		fmt.Fprintf(&b, "\n# Revoke: gcloud projects remove-iam-policy-binding %s --member=serviceAccount:%s --role=roles/container.clusterViewer\n", in.Setting("project"), p)

	case KindRancher, KindVSphere:
		b.WriteString(platformGrant(in, opt))

	case KindRegistry:
		b.WriteString(registryGrant(in))
	case KindModel:
		b.WriteString(modelGrant(in))
	case KindGitHub:
		b.WriteString(githubGrant(in))
	}
	return b.String()
}

// modelGrant says what connecting a model allows and how to keep it narrow.
// There is nothing to apply on Krino's side: the credential is issued and
// revoked at the model provider.
func modelGrant(in Integration) string {
	names := "Image and workload names are replaced with neutral labels before sending."
	if in.Setting("send_names") == "true" {
		names = "Image and workload names ARE sent (send_names=true)."
	}
	return `# An AI model is optional. Krino decides what needs fixing and explains it
# without one. A model is a second voice a reader can choose to consult.
#
# Nothing is sent unless a command names this connection (--model ` + in.Name + `)
# with --chat (questions a reader asks in the report) or --model-explain
# (its explanation of the most urgent, saved in the report).
#
# What is sent with a question or an explanation request:
#   - what the report shows about that vulnerability: the CVE identifier and
#     its public description, the affected package names and versions, what
#     an attack needs, whether it is being exploited, Krino's explanation
#     and Krino's decision
#   - general facts about where it runs (runs as root, reachable from the internet)
#   - with --chat, the reader's question and the conversation so far
# ` + names + `
# Never sent: credentials, secrets, source code, file contents, registry addresses.
#
# See exactly what would be sent, without sending it:
#   krino assess IMAGE --model ` + in.Name + ` --chat --model-preview
#
# For the credential, an administrator at the model provider should:
#   - create a key used only by Krino, so it can be revoked on its own
#   - give it permission to run the model and nothing else (no admin, no billing, no key management)
#   - set a spending limit if the provider offers one
#   - for a private model, prefer an address reachable only from where Krino runs
#
# To revoke: delete the key at the provider, then: krino integrate remove ` + in.Name + `
`
}

// githubGrant says what connecting a source repository allows and how to
// keep the token narrow. There is nothing to apply on Krino's side: the
// token is issued and revoked on GitHub.
func githubGrant(in Integration) string {
	repo := in.Setting("repository")
	return `# A source repository is optional. With one connected, Krino can propose
# library updates as a pull request: from the command line with
#   krino fix-libraries --bundle FILE --repository ` + in.Name + `
# and from the console, by anyone whose role lets them run fixes.
#
# What Krino does with the token:
#   - reads the files named in this connection: ` + in.Setting("files") + `
#   - creates a branch named krino/fix-libraries-..., commits the changed
#     version numbers to it, and opens a pull request
# What it never does: merge, push to an existing branch, or touch any
# other file.
#
# Make the token as narrow as that. On GitHub:
#   Settings > Developer settings > Personal access tokens > Fine-grained tokens
#   Repository access: Only select repositories > ` + repo + `
#   Permissions: Contents: Read and write; Pull requests: Read and write
#   Everything else: No access. Set an expiry.
# A GitHub App installed on that one repository with the same two
# permissions works the same way.
#
# Protect the default branch so that a pull request needs a review. Then a
# proposal from Krino is only ever a proposal.
#
# Revoke: delete the token on GitHub, then krino integrate remove ` + in.Name + `
`
}
