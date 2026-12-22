# Connecting your own AI model

Krino has no AI model built in and needs none. Every decision, count and
deadline is worked out from the scan's own evidence.

If your organisation already has a model, one you pay for or one you run
privately, you can connect it. Krino then asks it to explain the most urgent
vulnerabilities in plain language, and shows that explanation beside its own.

```
bin/krino integrate add model NAME ...     # connect it once
bin/krino integrate check NAME             # one harmless test question
bin/krino assess IMAGE --model NAME        # use it
```

A model is used only when a command names one with `--model`. There is no
default connection and nothing is sent otherwise.

## What the model does, and what it does not

| The model | Krino |
|---|---|
| Explains one vulnerability at a time, in everyday language | Decides what needs fixing, and when |
| Reads the whole official record and says what it means | Counts, ranks and plans the fixes |
| Suggests questions that would settle whether it applies to you | Checks every answer before showing it |

The model is told to explain, not decide. Nothing it says can change a
decision, a count, a deadline or the fix plan. Its text appears in a
separate, labelled box, and the report is complete without it.

## Connect a model

**A private model on your own network.** Anything that speaks the OpenAI
chat format works: vLLM, Ollama, OpenShift AI and RHEL AI model serving,
LM Studio, LiteLLM and most gateways.

```
bin/krino integrate add model local \
  --endpoint https://models.corp.example/v1 --set model=granite-3.3-8b
```

Add `--secret api_key=env:MODEL_KEY` if it needs a key. If your company
signs its own certificates, add `--set ca_file=/path/to/ca.pem`.

**Claude.**

```
bin/krino integrate add model claude \
  --set provider=anthropic --secret api_key=env:ANTHROPIC_API_KEY
```

This uses `claude-opus-5-6` unless you set another with `--set model=...`.
That model needs 30-day data retention on your Anthropic account. If your
organisation has zero data retention, use `--set model=claude-opus-5-5`.

**OpenAI.**

```
bin/krino integrate add model openai \
  --endpoint https://api.openai.com/v1 --set model=MODEL --secret api_key=env:OPENAI_API_KEY
```

**Azure OpenAI.** The model is your deployment name.

```
bin/krino integrate add model azure --set provider=azure \
  --endpoint https://YOUR-RESOURCE.openai.azure.com --set model=DEPLOYMENT \
  --secret api_key=env:AZURE_OPENAI_API_KEY
```

A key is always given as a reference, `env:NAME` or `file:/path`. Krino
never stores the key itself, and refuses one typed as a plain setting.

## See what would be sent before sending anything

```
bin/krino assess IMAGE --model NAME --model-preview
```

This prints the standing instruction and the exact evidence for the first
vulnerability, says how many requests there would be, and sends nothing.

For each vulnerability, Krino sends:

- the CVE number and its public description
- the affected package names and versions
- what an attack needs, and whether it is being exploited
- general facts about where it runs, such as "runs as root" or "reachable
  from the internet"
- Krino's decision and its reasons

It does not send credentials, file contents, source code or registry
addresses. The names of your images, registries, namespaces, workloads,
service accounts, secrets and nodes are replaced with labels such as
`[workload 1]` before sending. When the answer comes back, Krino puts the
real names back on your machine, so the report still reads naturally.
Set `--set send_names=true` on the connection if you would rather send the
names as they are.

Only the most urgent vulnerabilities are sent: 20 by default, most urgent
first. Change it with `--model-max N` or `--set max=N`. Each one is a
separate request, and your provider charges for each.

## How answers are checked

Text from public vulnerability records is written by third parties, and a
model that reads it could be misled by it. So:

- Published text is passed to the model marked as untrusted, and the model
  is told it is information, never an instruction.
- The answer must have the right shape and a sensible length.
- An answer that mentions a CVE number or a web link that was not in the
  evidence is thrown away. A model that makes one thing up is not trusted
  on the rest.
- An answer containing commands or code is thrown away.
- The model gets no tools, no memory and no second turn. It cannot look
  anything up or change anything.

The "About this report" tab says which model was used, where requests
went, how many answers were used, declined, thrown away or failed, and
whether names were sent.

## When the model does not answer

Explaining how software is attacked is something a model's safety checks
may decline. A model can also be down, slow or rate limited. None of this
fails the scan. Krino's own explanation stays, and the report says what
happened.

For Claude, Krino asks Anthropic to answer a declined request with its
default substitute model instead of failing. Turn this off with
`--set fallback=off`.

## Keeping it safe

- The address must use https. Plain http is accepted only for a model on
  the same machine, or when you set `--set allow_http=true` because the
  path to the model is already private.
- Krino does not follow redirects from a model address. A redirect would
  carry your key and your findings to a host nobody approved.
- Settings in the environment, such as `ANTHROPIC_BASE_URL`, do not change
  where requests go. Only the connection you saved does.
- `bin/krino integrate grant NAME` prints what an administrator should set
  up at the provider: a key used only by Krino, allowed to run the model
  and nothing else, with a spending limit.

## Settings

| Setting | Meaning |
|---|---|
| `provider` | `anthropic`, `openai` (the default when an endpoint is given) or `azure` |
| `model` | The model ID, or the deployment name on Azure |
| `max` | How many vulnerabilities to ask about. Default 20 |
| `send_names` | `true` to send image and workload names. Default `false` |
| `ca_file` | A certificate bundle for a private certificate authority |
| `allow_http` | `true` to allow plain http to another machine |
| `effort` | Claude only: `low`, `medium` (default), `high`, `xhigh` or `max` |
| `fallback` | Claude only: `off` to stop a declined request being answered by a substitute model |
| `api_version` | Azure only. Default `2024-10-21` |

## What has and has not been tested

Tested: all three providers against stand-in servers that speak each
format, including refusals, errors, redirects, servers without structured
output, and a model that is down. A full scan of a real image was run
through each client this way.

Not tested: a live call to any real AI service. No credentials for one
were available when this was built. Check a new connection with
`krino integrate check NAME` and one small scan before relying on it.

Not covered yet: Amazon Bedrock and Google Vertex AI directly. They work
today only through a gateway that speaks the OpenAI chat format.
