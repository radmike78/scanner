# AI security and guardrails

When `krino assess` finds an image that runs, serves or calls AI models, the
report gets an **AI workloads** tab. Each workload there has a security
review: a row for every control Krino has evidence about, and a list of
questions for the controls no scan can see.

This page says what is checked, where each check comes from, and what is
left to a person.

## Where the checks come from

Two bodies publish what "secure" means for an AI system. Krino follows both.

| Body | What Krino takes from it |
|---|---|
| [Open Secure AI Alliance](https://secureaialliance.org/) | The layout of the review. Its SAFE working group (Shared AI Findings Exchange, version 1.0, October 2026) examines an AI incident layer by layer: model, instructions, safeguards, tools, environment, monitoring, human operations, supply chain, serving path, authorization, workflow. Krino's review uses the same layers, and the same rule that missing evidence is "insufficient evidence", not a pass |
| [Coalition for Secure AI](https://www.coalitionforsecureai.org/) (CoSAI, an OASIS Open project) | The controls themselves: its papers on signing model artifacts, Model Context Protocol security, secure-by-design agentic systems and zero trust for AI systems, and the risks and controls named in its risk map |

SAFE's layer names are used under its Creative Commons Attribution 4.0
licence. Krino is not a member of either body and nothing here is endorsed
by them.

The Alliance's own summary of the point: an AI agent "is more than a
language model. It's a software system built from models, the harnesses that
let it observe context and take action, and the guardrails that constrain
what it can do." A container and cluster scanner sees a good part of that
system, and this review is that part.

## How a control is marked

| Mark | Meaning |
|---|---|
| **Act now** | Krino has evidence of something wrong: a model file that would run commands, or one that differs from its signature |
| **Needs attention** | The control is missing or weak |
| **Krino cannot see this** | No evidence either way. It is never counted as a pass |
| **Present, not proven** | The control exists, but a scan cannot show that it is used or that it works |
| **In place** | The evidence supports it |

`--fail-on fix_now` fails on an **Act now** row. The other marks do not fail
a build: they need a person's judgement.

## What is checked

| Layer | Control | What Krino looks at | Needs |
|---|---|---|---|
| Supply chain | Model files cannot run code | The format of every model file, and for Python pickles, what the file would import when loaded | An image |
| Supply chain | Models are signed, and unchanged since | Model signatures shipped in the image, compared with a SHA-256 of each model file | An image |
| Supply chain | No known vulnerabilities that need fixing now | The rest of the report | An image |
| Safeguards | Prompts and answers are checked (guardrails) | Guardrail software in the image, and, in a cluster, guardrail software in any other image running in the same namespace | An image; better with a cluster |
| Tools | What a model can make it do is limited | Model Context Protocol libraries, and software that runs code a model writes or lets one drive a browser | An image |
| Tools | It holds no more access than it needs | Secrets given to the workload, whether its service account token is mounted, and what that account can do | A cluster, and the permission rules (`krino integrate grant NAME --include-rbac`) |
| Environment | It is contained | Root, privileged mode, host access, added capabilities | A cluster. From an image alone, only its default user |
| Environment | Where it can connect is limited | Whether a network policy that restricts outgoing connections selects the workload | A cluster, `--include-network-policies`, and permission to list network policies |
| Environment | Only the right callers can reach it | Whether it is reachable from the internet, the cluster, or nothing | A cluster |

Reading permission rules and network policies are separate grants that an
administrator chooses to give. Krino's standard reader role includes
neither, and a scan without them marks those rows "Krino cannot see this".
A network policy list that is refused or cut short is recorded as a gap and
is not treated as "no policy".

### Guardrails

A guardrail checks what goes into a model and what comes out: injected
instructions, leaked secrets or personal data, output that must not reach a
user or another system.

Krino recognises these by package, program or model name: NVIDIA NeMo
Guardrails, Guardrails AI, LLM Guard, OpenAI Guardrails, Microsoft Presidio,
Rebuff, LangKit, clients for Azure AI Content Safety and Google Model Armor,
the guardrails orchestrator used by Red Hat OpenShift AI, and the guardrail
models Llama Guard, IBM Granite Guardian, Prompt Guard and ShieldGemma.

- Found in the image, or running beside it: **Present, not proven**. Krino
  cannot see whether every request passes through it or what it is set to
  stop. Ask for its rules and a test that shows it blocking something.
- Not found, image scanned alone: **Krino cannot see this**. A guardrail is
  often a separate service.
- Not found, cluster scanned: **Needs attention**. Nothing in the image or
  in any other image in its namespace. One may still exist in a gateway,
  another namespace or a hosted service, and the report says so.

A workload that runs in several namespaces needs a guardrail in each.

### Model signatures

Krino reads [OpenSSF Model Signing](https://github.com/ossf/model-signing-spec)
signatures, the format CoSAI's guidance on signing model artifacts is built
on. A signature lists each of a model's files with its digest. Krino
fingerprints every model file in the image and compares.

| Result | Meaning |
|---|---|
| Matches | The file is what was signed. **Krino has not checked who signed it** |
| Different | The file changed after signing, or the signature is for another version. Marked **Act now** |
| No signature | Nothing in the image proves where the file came from |

Checking the signer needs the identity or key you expect, which Krino is not
given. Do it with the signing tool:
`model_signing verify MODEL --signature model.sig --identity WHO --identity-provider ISSUER`.
The report shows who a signature says it is from, as a claim.

Every model file's SHA-256 is in the report whether or not it is signed, so
a deployment can be pinned to the exact files that were reviewed.

## What a scan cannot see

The remaining layers are about how the system is run. Krino lists them as
questions under each workload, for whoever owns it:

| Layer | Question |
|---|---|
| Monitoring | Are prompts, tool calls and answers recorded somewhere the workload cannot change, and is anyone told when it behaves unexpectedly? |
| Human operations | Who can stop it, and how quickly? Which actions wait for a person's approval? If it does something it should not, who is told and what evidence is kept? |
| Authorization and commitment | Is each action checked against what the person it acts for is allowed to do, by something outside the model? Do its credentials expire? |
| Workflow composition | Is there a limit on steps, time and spending for one task? |
| Instructions | Are the system prompt and tool descriptions reviewed and versioned like code? |
| Model | Has it been tested with hostile input, in the languages it will be used in? |

CoSAI's position on the third is worth quoting: "authorization can never be
delegated to the model itself". A rule that exists only in a prompt can be
talked around.

## What Krino does not do

- **Test how a model behaves.** No prompt-injection tests, no red teaming.
- **Prove a guardrail works**, or that requests are routed through it.
- **Verify who signed a model** as part of `assess`. A separate command,
  `krino verify-model`, checks one model file against a provenance
  statement and a key you supply; see [collection.md](collection.md).
- **Read model-serving objects in a cluster.** KServe and OpenShift AI
  resources, and GPU requests, are not read yet. An AI workload in a cluster
  is recognised from its image.
- **See models fetched at start-up**, or signatures kept outside the image.
- **Work out what a network policy allows.** It counts the policies that
  select a workload.
- **Report incidents.** SAFE is an exchange its members report to. Krino
  does not send anything to it.

## What has been tested

| Test | Result |
|---|---|
| A model signed with the OpenSSF `model_signing` tool, in a real image | Read, compared, and marked as matching |
| The same, with the model file swapped after signing | Marked "Act now", named in the report's first line, and `--fail-on fix_now` failed |
| A local Kubernetes API with two AI agents built on a Red Hat UBI Python image with the real `mcp`, `langchain-core`, `bentoml` and `nemoguardrails` packages installed: one exposed, privileged, with a token that can read Secrets and no guardrail; one locked down with NeMo Guardrails beside it and a default-deny network policy | Every row came out as the configuration warranted: six "Needs attention" on the first, none from the cluster settings on the second, and the guardrail found beside it |
| The same cluster with permission to list network policies taken away | A gap was recorded and the row said Krino could not see it |

Not tested: a real OpenShift AI cluster, the OpenShift AI guardrails
orchestrator image, a signature made through Sigstore with a real identity
(the format is covered by a unit test with a generated certificate), and
any workload on a GPU.
