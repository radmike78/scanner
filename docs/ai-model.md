# Connecting your own AI model

Krino has no AI model built in and needs none. It decides what needs fixing
and writes every explanation in the report from the scan's own evidence.
That does not change when you connect a model.

If your organisation already has a model, one it pays for or one it runs
privately, you can connect it as an option. The report then has a box under
each vulnerability for asking that model about what you are reading.

```
bin/krino integrate add model NAME ...        # connect it once
bin/krino integrate check NAME                # one harmless test question
bin/krino assess IMAGE --model NAME --chat    # open the report and ask
```

Krino prints an address. Open it in a browser on the same machine. Under
each vulnerability, below Krino's explanation, is **Ask your AI model about
this**, with a few ready questions and a box for your own:

- What is your own read of this vulnerability?
- Explain this more simply
- Does this apply to us? What should we check?
- What would an attacker do after getting in?
- What can we do until it is fixed?
- How do I explain this to my manager?

The Summary tab has the same box for questions about the whole report.

A model is used only when a command names one with `--model`. Nothing is
sent until you ask a question.

## What the model does, and what it does not

| Krino | Your model |
|---|---|
| Decides what needs fixing, and when | Reads what the report shows and answers your questions about it |
| Writes the explanation on the page | Gives a second view, in its own words, clearly marked as its own |
| Counts, ranks and plans the fixes | Cannot change a decision, a count, a deadline or the plan |

Krino's explanation is never replaced. The model's answers appear in their
own box, below it, and only when you ask.

## Saving the model's explanation in the report

The chat needs Krino running. To put the model's explanation into the
report file itself, so it can be shared with people who do not run Krino:

```
bin/krino assess IMAGE --model NAME --model-explain
```

Krino asks the model to explain the most urgent vulnerabilities, 20 by
default, and saves each answer in the report under Krino's own explanation,
marked as the model's. You can use `--chat` and `--model-explain` together.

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
bin/krino assess IMAGE --model NAME --chat --model-preview
```

This prints the standing instruction and exactly what an example question
would send, and sends nothing.

A question sends what the report shows about the vulnerability you are
reading:

- the CVE number and its public description
- the affected package names and versions
- what an attack needs, and whether it is being exploited
- general facts about where it runs, such as "runs as root" or "reachable
  from the internet"
- Krino's own explanation, and its decision and reasons
- your question, and the last few questions and answers in that
  conversation

It does not send credentials, file contents, source code or registry
addresses. The names of your images, registries, namespaces, workloads,
service accounts, secrets and nodes are replaced with labels such as
`[workload 1]` before sending. When the answer comes back, Krino puts the
real names back on your machine, so the report still reads naturally.
Set `--set send_names=true` on the connection if you would rather send the
names as they are.

With `--chat`, one request is sent each time you ask, and your provider
charges for each. With `--model-explain`, only the most urgent
vulnerabilities are sent: 20 by default. Change it with `--model-max N` or
`--set max=N`.

## How answers are checked

Text from public vulnerability records is written by third parties, and a
model that reads it could be misled by it. So:

- Published text is passed to the model marked as untrusted, and the model
  is told it is information, never an instruction.
- An answer must have a sensible length, and is only ever shown as plain
  text. Nothing in it can run in the page.
- An answer that mentions a CVE number or a web link that was not in the
  report is not shown. A model that makes one thing up is not trusted on
  the rest. You are told, and can ask again.
- A saved explanation (`--model-explain`) containing commands or code is
  thrown away. In the chat you may ask how to fix or check something, so
  ordinary commands are allowed there.
- The model gets no tools and no memory. It cannot look anything up or
  change anything.

The "About this report" tab says which model is in use, where questions
go, and whether names are sent.

## Who can use the chat

- The page is served on this machine only (`127.0.0.1`). Krino refuses any
  other address. To use it from another machine, open an SSH tunnel.
- The address Krino prints contains a code made for that run. Without it,
  the page is not shown and questions are refused, so another user or
  program on the machine cannot use your model through it.
- Another website open in your browser cannot send it questions.
- Krino's log records that a question was asked and how long it took. It
  never records the question or the answer.
- One run forwards at most 500 questions. Press Ctrl+C to stop.

## When the model does not answer

Explaining how software is attacked is something a model's safety checks
may decline. A model can also be down, slow or rate limited. None of this
fails the scan or changes the report. Krino's own explanation is still
there, and the page tells you what happened.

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
| `max` | With `--model-explain`: how many vulnerabilities to ask about. Default 20 |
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
through each client this way, and the chat page was driven in a browser at
desktop and phone sizes.

Not tested: a live call to any real AI service. No credentials for one
were available when this was built. Check a new connection with
`krino integrate check NAME` and one small scan before relying on it.

Not covered yet: Amazon Bedrock and Google Vertex AI directly. They work
today only through a gateway that speaks the OpenAI chat format.
