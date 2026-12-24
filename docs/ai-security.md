# AI security and guardrails

When `krino assess` finds an image that runs, serves or calls AI models, the
report gets an **AI workloads** tab. Each workload there has a security
review: a row for every control Krino has evidence about, and a list of
questions for the controls no scan can see.

This page says what is checked, where each check comes from, and what is
left to a person.

## Where the checks come from

Three bodies publish what "secure" means for an AI system. Krino follows
all three.

| Body | What Krino takes from it |
|---|---|
| [Open Secure AI Alliance](https://secureaialliance.org/) | The layout of the review. Its SAFE working group (Shared AI Findings Exchange, version 1.0, October 2026) examines an AI incident layer by layer: model, instructions, safeguards, tools, environment, monitoring, human operations, supply chain, serving path, authorization, workflow. Krino's review uses the same layers, and the same rule that missing evidence is "insufficient evidence", not a pass |
| [Coalition for Secure AI](https://www.coalitionforsecureai.org/) (CoSAI, an OASIS Open project) | The controls themselves: its papers on signing model artifacts, Model Context Protocol security, secure-by-design agentic systems and zero trust for AI systems, and the risks and controls named in its risk map |

| [OWASP](https://genai.owasp.org/) | The risk names in its Top 10 for Agentic Applications 2026 (ASI01 to ASI10), cited beside the checks on MCP servers |

SAFE's layer names are used under its Creative Commons Attribution 4.0
licence. Krino is not a member of any of these bodies and nothing here is
endorsed by them.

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

`--fail-on fix_now` fails on an **Act now** row. It also fails when a model
file that can run code could not be read: a part of the image that was not
checked has not passed. The other marks do not fail a build: they need a
person's judgement.

## What is checked

| Layer | Control | What Krino looks at | Needs |
|---|---|---|---|
| Supply chain | Code inside model files | The format of every model file, and for Python pickles, what the file would import when loaded | An image |
| Supply chain | Model signatures | Model signatures shipped in the image, compared with a SHA-256 of each model file | An image |
| Supply chain | Known vulnerabilities | The rest of the report | An image |
| Safeguards | Guardrails on prompts and answers | Guardrail software in the image, and, in a cluster, guardrail software in any other image running in the same namespace | An image; better with a cluster |
| Tools | Tools a model can use | Model Context Protocol libraries, and software that runs code a model writes or lets one drive a browser | An image |
| Tools | MCP servers a model is given | The settings files that say which MCP servers a model may use: which run commands, which are given the whole filesystem, which run tools without asking a person | An image |
| Supply chain | Where MCP server code comes from | Whether each server is downloaded when the application starts, and whether it is held to one exact version or digest | An image |
| Tools | Connections to MCP servers | Whether a server on the network is reached over plain http | An image |
| Tools | Credentials in MCP settings | Keys written into the settings file, as opposed to a reference to one kept elsewhere | An image |
| Tools | Access it holds | Secrets given to the workload, whether its service account token is mounted, and what that account can do | A cluster, and the permission rules (`krino integrate grant NAME --include-rbac`) |
| Environment | Containment | Root, privileged mode, host access, added capabilities | A cluster. From an image alone, only its default user |
| Environment | Outgoing connections | Whether a network policy that restricts outgoing connections selects the workload | A cluster, `--include-network-policies`, and permission to list network policies |
| Environment | Who can reach it | Whether it is reachable from the internet, the cluster, or nothing | A cluster |

Reading permission rules and network policies are separate grants that an
administrator chooses to give. Krino's standard reader role includes
neither, and a scan without them marks those rows "Krino cannot see this".
A network policy list that is refused or cut short is recorded as a gap and
is not treated as "no policy".

### MCP servers

An MCP (Model Context Protocol) server gives a model tools: read these
files, query that database, run this command. AI applications keep the list
of servers a model may use in a settings file. Krino reads those files, so
the report says what a model in the image has been handed.

| File | Used by |
|---|---|
| `.mcp.json`, `.claude.json` | Claude Code |
| `claude_desktop_config.json` | Claude Desktop |
| `.cursor/mcp.json` | Cursor |
| `.vscode/mcp.json`, `mcp-config.json` | Visual Studio Code and GitHub Copilot |
| `mcp_config.json` | Windsurf |
| `cline_mcp_settings.json` | Cline |
| `.gemini/settings.json` | Gemini CLI |
| any other `.json` file with `mcp` in its name | read if it has the same layout |

For each server the report says how it is started or reached, and what
stands out:

- **Not held to a fixed version.** `npx -y some-server`, `uvx some-server`
  or a container image by tag downloads whatever is current when the
  application starts. What runs can change while the image stays the same,
  and Krino has not scanned it. A package pinned to an exact version, or an
  image pinned to a digest, is not flagged. The report still notes that a
  pinned package's own dependencies are not pinned by that.
- **Runs commands**, **given the whole filesystem**, **drives a web
  browser**. Recognised from the server's name, package and arguments.
- **Its tools run without a person being asked.** The settings switch
  approval off (`autoApprove`, `alwaysAllow`, `trust`).
- **Not encrypted.** A server on another machine reached over `http`.
- **A credential is written in its settings.** A key in `env` or `headers`
  given as a value. A reference such as `${TOKEN}` is not flagged. The
  value is never kept; the report names the variable. It also appears in
  the [Credentials and harm](credentials-and-harm.md) tab.

What Krino cannot tell from a settings file: what a server's tools really
do. That is in the server's code. A server Krino did not flag has not been
shown to be safe. Recognition of "runs commands" and the like is by name,
so a server called something unrevealing is not caught.

Settings a person adds on their own machine after the image is built are
not in the image and are not seen.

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
| An image with two MCP settings files naming six servers (unpinned `npx` and `uvx`, a pinned one that runs commands with approval switched off, an image pinned by digest, one over plain http, one over https), a pickle that runs a command, and a 260 MB PyTorch file | Four MCP rows marked "Needs attention" with the right servers named in each; the pinned and https servers not flagged; the key in the settings named by variable and never shown; the pickle marked "Act now"; the large file reported as not read, and `--fail-on fix_now` failed. Checked in a browser at desktop and phone width |

Not tested: MCP settings files written by the tools themselves (the
layouts were taken from each tool's documentation and are covered by unit
tests), a real OpenShift AI cluster, the OpenShift AI guardrails
orchestrator image, a signature made through Sigstore with a real identity
(the format is covered by a unit test with a generated certificate), and
any workload on a GPU.
