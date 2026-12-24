package explain

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/mcpconfig"
	"github.com/radmike78/scanner/pkg/modelfile"
)

// An image that runs AI models is attacked through more than its packages.
// Its model files can carry code, the address it answers on is an entry
// point that often has no login, and an application that acts on a model's
// answer can be steered by whoever writes the text the model reads.
//
// Krino says when an image is an AI workload, what makes it one, and what
// is in its model files. Vulnerabilities in the AI software itself are
// found and explained like any other. What Krino does not do is test how a
// model behaves: that is a different kind of test, and the report says so.

// AIWorkload describes one image that runs, serves or calls AI models.
type AIWorkload struct {
	Target string `json:"image"`
	// What says what it is, in a sentence.
	What string `json:"what_it_is"`
	// Software is the AI software found, with what each is for.
	Software []string `json:"ai_software,omitempty"`
	// Review is the security review: one row for each control Krino has
	// evidence about, the most serious first.
	Review []AICheck `json:"security_review,omitempty"`
	// Tally sums the review up in a line.
	Tally string `json:"security_review_in_short,omitempty"`
	// Ask are the controls no scan can see, as questions for whoever
	// runs the workload.
	Ask []AIQuestion `json:"questions_for_the_owner,omitempty"`
	// Models are the model files found in the image.
	Models []ModelView `json:"model_files,omitempty"`
	// RunsCommands counts model files that would run commands when loaded.
	RunsCommands int `json:"model_files_that_run_commands"`
	// Changed counts model files that differ from what their signature
	// says they contained.
	Changed int `json:"model_files_changed_since_signing"`
	// CanRunCode counts model files in a format that can carry code, in
	// which nothing suspicious was seen or which could not be read.
	CanRunCode int `json:"model_files_that_can_carry_code"`
	// NotRead counts the ones among those that Krino could not read, so
	// what they would run when loaded is not known.
	NotRead int `json:"model_files_not_checked"`
	// Servers are the MCP servers this image sets up for a model to use.
	Servers []MCPServer `json:"mcp_servers,omitempty"`
	// Check are the review's findings that need action, as sentences.
	Check []string `json:"what_to_check"`

	// What linkGuardrails needs to look for a guardrail service running
	// beside this one.
	namespaces []string
	guards     []string
	wantsGuard bool
}

// AIStatus is where one control stands.
type AIStatus string

const (
	// AIActNow is evidence of something wrong that should not wait.
	AIActNow AIStatus = "act_now"
	// AIAttention is a control that is missing or weak.
	AIAttention AIStatus = "needs_attention"
	// AIPresent is a control that exists, where a scan cannot show that
	// it is used or that it works.
	AIPresent AIStatus = "present"
	// AIInPlace is a control the evidence supports.
	AIInPlace AIStatus = "in_place"
	// AIUnknown is a control Krino has no evidence about either way.
	AIUnknown AIStatus = "not_visible"
)

// Label is the status in a reader's words.
func (s AIStatus) Label() string {
	switch s {
	case AIActNow:
		return "Act now"
	case AIAttention:
		return "Needs attention"
	case AIPresent:
		return "Present, not proven"
	case AIInPlace:
		return "In place"
	}
	return "Krino cannot see this"
}

// AICheck is one row of the security review.
type AICheck struct {
	// Layer is the part of the system the control belongs to, in the
	// Open Secure AI Alliance's terms.
	Layer   string   `json:"control_layer"`
	Title   string   `json:"control"`
	Status  AIStatus `json:"status"`
	Label   string   `json:"status_label"`
	Finding string   `json:"what_krino_found"`
	Do      string   `json:"what_to_do,omitempty"`
	// Guidance names the published guidance the control comes from.
	Guidance string `json:"guidance,omitempty"`
	// unnamed is the finding without the file names in it, for when
	// names are not to leave the machine.
	unnamed string
}

// AIQuestion is a control a scan cannot see, as a question to ask.
type AIQuestion struct {
	Layer    string `json:"control_layer"`
	Question string `json:"question"`
}

// The control layers are the ones the Open Secure AI Alliance's SAFE
// working group reviews an AI incident across (SAFE 1.0, CC BY 4.0).
const (
	layerSupply   = "Supply chain"
	layerGuards   = "Safeguards"
	layerTools    = "Tools"
	layerEnv      = "Environment"
	layerMonitor  = "Monitoring"
	layerHuman    = "Human operations"
	layerAuthz    = "Authorization and commitment"
	layerInstruct = "Instructions"
	layerModel    = "Model"
	layerWorkflow = "Workflow composition"
)

// ModelView is one model file, for a reader.
type ModelView struct {
	Path   string         `json:"path"`
	Size   string         `json:"size"`
	Format string         `json:"format"`
	Risk   modelfile.Risk `json:"risk"`
	// Verdict answers "can loading it run code?" in a few words.
	Verdict string `json:"can_loading_it_run_code"`
	Detail  string `json:"detail,omitempty"`
	// Signed answers "is it signed?" in a few words.
	Signed string `json:"signed"`
	SHA256 string `json:"sha256,omitempty"`
}

// aiKind is the part a piece of AI software plays.
type aiKind int

const (
	aiServe aiKind = iota // answers requests with a model
	aiFramework
	aiAgent // sends text to a model and acts on the answer
	aiVector
	aiTool  // notebooks, tracking, user interfaces
	aiGuard // checks what goes into a model and what comes out
	aiMCP   // gives a model tools to call
	aiExec  // lets a model run code or drive a browser
)

type aiSoftware struct {
	names []string
	label string
	kind  aiKind
}

// aiCatalogue names the AI software Krino recognises by package name.
var aiCatalogue = []aiSoftware{
	{[]string{"vllm"}, "vLLM, a server that answers requests with large language models", aiServe},
	{[]string{"ollama"}, "Ollama, which downloads and serves language models", aiServe},
	{[]string{"tritonclient", "tritonserver", "nvidia-pytriton"}, "NVIDIA Triton, a server that answers requests with models", aiServe},
	{[]string{"text-generation", "text-generation-inference"}, "Hugging Face text generation inference, a model server", aiServe},
	{[]string{"torchserve", "torch-model-archiver"}, "TorchServe, a server that answers requests with PyTorch models", aiServe},
	{[]string{"tensorflow-serving-api"}, "TensorFlow Serving, a server that answers requests with models", aiServe},
	{[]string{"bentoml", "mlserver", "kserve", "seldon-core", "ray"}, "a framework for serving models over the network", aiServe},
	{[]string{"llama-cpp-python", "ctransformers", "mlc-llm"}, "a library that runs language models inside the application", aiServe},
	{[]string{"torch"}, "PyTorch, a framework for building and running models", aiFramework},
	{[]string{"tensorflow", "tensorflow-cpu", "tensorflow-gpu", "tf-nightly", "keras", "jax"}, "TensorFlow, Keras or JAX, frameworks for building and running models", aiFramework},
	{[]string{"transformers", "diffusers", "sentence-transformers", "accelerate", "peft", "optimum"}, "Hugging Face libraries for running language and image models", aiFramework},
	{[]string{"onnxruntime", "onnxruntime-gpu", "onnx", "openvino", "tensorrt"}, "a runtime for running exported models", aiFramework},
	{[]string{"scikit-learn", "xgboost", "lightgbm", "catboost"}, "a library for classical machine-learning models", aiFramework},
	{[]string{"langchain", "langchain-core", "langchain-community", "langgraph", "llama-index", "llama-index-core", "haystack-ai", "semantic-kernel", "autogen", "pyautogen", "crewai", "dspy", "smolagents"}, "a framework for building applications and agents on top of language models", aiAgent},
	{[]string{"openai", "anthropic", "google-generativeai", "google-genai", "cohere", "mistralai", "litellm", "huggingface-hub", "boto3-bedrock"}, "a client library for calling a hosted AI model", aiAgent},
	{[]string{"langchain4j", "spring-ai-core", "spring-ai-openai", "spring-ai-model"}, "a Java framework for building applications on top of language models", aiAgent},
	{[]string{"chromadb", "qdrant-client", "pymilvus", "weaviate-client", "faiss-cpu", "faiss-gpu", "pinecone-client", "pinecone", "lancedb", "pgvector"}, "a vector database or its client, used to give a model documents to draw on", aiVector},
	{[]string{"mlflow", "mlflow-skinny", "wandb", "gradio", "streamlit", "jupyterlab", "notebook", "jupyter-server", "open-webui", "chainlit"}, "a tool for tracking, demonstrating or working with models", aiTool},
	{[]string{"djl-api", "deeplearning4j-core"}, "a Java library for running models", aiFramework},

	{[]string{"nemoguardrails"}, "NVIDIA NeMo Guardrails, which checks what goes into a model and what comes out", aiGuard},
	{[]string{"guardrails-ai"}, "Guardrails AI, which checks what goes into a model and what comes out", aiGuard},
	{[]string{"llm-guard"}, "LLM Guard, which checks prompts and answers for injected instructions and leaked data", aiGuard},
	{[]string{"openai-guardrails"}, "OpenAI Guardrails, which checks what goes into a model and what comes out", aiGuard},
	{[]string{"presidio-analyzer", "presidio-anonymizer"}, "Microsoft Presidio, which finds and removes personal data in text", aiGuard},
	{[]string{"rebuff"}, "Rebuff, which detects injected instructions in prompts", aiGuard},
	{[]string{"langkit"}, "LangKit, which measures prompts and answers for injected instructions and leaked data", aiGuard},
	{[]string{"azure-ai-contentsafety"}, "a client for Azure AI Content Safety, a service that checks prompts and answers", aiGuard},
	{[]string{"google-cloud-modelarmor"}, "a client for Google Model Armor, a service that checks prompts and answers", aiGuard},

	{[]string{"mcp", "fastmcp", "@modelcontextprotocol/sdk", "spring-ai-mcp", "mcp-spring-webmvc", "mcp-spring-webflux", "github-com/mark3labs/mcp-go", "github-com/modelcontextprotocol/go-sdk"}, "the Model Context Protocol (MCP), which gives a model tools it can call", aiMCP},
	{[]string{"open-interpreter", "e2b", "e2b-code-interpreter", "langchain-experimental"}, "software that runs code a model writes", aiExec},
	{[]string{"browser-use"}, "software that lets a model drive a web browser", aiExec},
}

// guardModels are guardrail models, recognised by a word in a model
// file's path.
var guardModels = map[string]string{
	"llama-guard":      "Llama Guard",
	"llamaguard":       "Llama Guard",
	"granite-guardian": "IBM Granite Guardian",
	"prompt-guard":     "Prompt Guard",
	"shieldgemma":      "ShieldGemma",
}

// guardPrograms are guardrail services that are programs, by a word in
// how the image starts or in a program's path.
var guardPrograms = map[string]string{
	"fms-guardrails-orchestr8": "the guardrails orchestrator used by Red Hat OpenShift AI, which sends prompts and answers through detectors",
	"nemoguardrails":           "NVIDIA NeMo Guardrails, which checks what goes into a model and what comes out",
}

// served names model servers that are programs, not Python packages, by a
// word in how the image starts or in a program's path.
var served = map[string]string{
	"ollama":                   "Ollama, which downloads and serves language models",
	"tritonserver":             "NVIDIA Triton, a server that answers requests with models",
	"text-generation-launcher": "Hugging Face text generation inference, a model server",
	"vllm":                     "vLLM, a server that answers requests with large language models",
	"tensorflow_model_server":  "TensorFlow Serving, a server that answers requests with models",
	"llama-server":             "llama.cpp, a server that answers requests with language models",
	"local-ai":                 "LocalAI, a server that answers requests with language models",
}

func normalName(n string) string {
	if i := strings.LastIndex(n, ":"); i >= 0 {
		n = n[i+1:]
	}
	return strings.NewReplacer("_", "-", ".", "-").Replace(strings.ToLower(n))
}

// placed is what is known about where an image runs. It is empty for an
// image scanned without its cluster.
type placed struct {
	runs     []*asset.Workload
	exposure asset.Exposure
	fixNow   int
	// policiesRead is set when the cluster's network policies were read.
	policiesRead bool
}

// aiWorkload works out whether an image is an AI workload and, if it is,
// what a person should know about it. It returns nil for one that is not.
func aiWorkload(a *asset.Asset, t Target, at placed) *AIWorkload {
	if a == nil {
		return nil
	}
	have := map[aiKind][]string{}
	seen := map[string]bool{}
	note := func(label string, kind aiKind, name, version string) {
		if label == "" || seen[label] {
			return
		}
		seen[label] = true
		switch {
		case (strings.HasPrefix(label, "a ") || strings.HasPrefix(label, "software ") || strings.HasPrefix(label, "the Model")) && name != "":
			// A description, not a name: say which package it is.
			label = strings.TrimSpace(name+" "+version) + ", " + label
		case version != "":
			label += " (" + version + ")"
		}
		have[kind] = append(have[kind], label)
	}
	byName := map[string]asset.Package{}
	for _, p := range a.Packages {
		switch p.Type {
		case "python", "java", "npm", "golang":
			byName[normalName(p.Name)] = p
		}
	}
	for _, s := range aiCatalogue {
		for _, n := range s.names {
			if p, ok := byName[n]; ok {
				note(s.label, s.kind, p.Name, p.Version)
				break
			}
		}
	}
	var words []string
	if a.Config != nil {
		words = append(append(words, a.Config.Entrypoint...), a.Config.Cmd...)
	}
	for _, b := range a.Binaries {
		words = append(words, b.Path)
	}
	for _, w := range words {
		base := path.Base(strings.Fields(w + " x")[0])
		if label, ok := served[base]; ok {
			note(label, aiServe, "", "")
		}
		if label, ok := guardPrograms[base]; ok {
			note(label, aiGuard, "", "")
		}
	}

	w := &AIWorkload{Target: t.Name}
	var models []modelfile.File
	var sigs []modelfile.Signature
	if a.Facts != nil {
		models, sigs = a.Facts.Models, a.Facts.ModelSignatures
	}
	cover := modelfile.Cover(sigs, models)
	var notRead, signedOK, unsigned int
	var runs, changed []string
	for _, m := range models {
		lower := strings.ToLower(m.Path)
		for word, name := range guardModels {
			if strings.Contains(lower, word) {
				note(name+", a model that checks prompts and answers", aiGuard, "", "")
			}
		}
		v := ModelView{Path: m.Path, Size: humanBytes(m.Size), Format: m.Format, Risk: m.Risk, Detail: m.Note, SHA256: m.SHA256}
		switch m.Risk {
		case modelfile.RunsCommands:
			w.RunsCommands++
			runs = append(runs, m.Path)
			v.Verdict = "Yes, and this one would"
			v.Detail = "When loaded it would import " + strings.Join(m.Suspicious, ", ") + ", which has no place in a model file: it runs commands, opens connections or evaluates text."
		case modelfile.CanRunCode:
			w.CanRunCode++
			switch {
			case m.Inspected && len(m.Unrecognised) > 0:
				v.Verdict = "Yes. Nothing dangerous was seen in it"
				v.Detail = "It imports code Krino does not recognise as machine-learning code: " + strings.Join(firstN(m.Unrecognised, 5), ", ") + ". That is usually the application's own classes."
			case m.Inspected:
				v.Verdict = "Yes. Nothing dangerous was seen in it"
			default:
				notRead++
				v.Verdict = "Yes. This one was not checked"
			}
		case modelfile.DataOnly:
			v.Verdict = "No"
		default:
			v.Verdict = "It depends on what is inside"
		}
		switch c, ok := cover[m.Path]; {
		case !ok:
			unsigned++
			v.Signed = "No signature found"
		case c.State == modelfile.Matches:
			signedOK++
			v.Signed = "Yes, and it matches. The signer was not checked"
		case c.State == modelfile.Differs:
			w.Changed++
			changed = append(changed, m.Path)
			v.Signed = "A signature lists it, and the file is different"
		default:
			v.Signed = "A signature lists it. Krino could not compare them"
		}
		w.Models = append(w.Models, v)
	}
	// The dangerous ones first, then the ones that could be.
	rank := map[modelfile.Risk]int{modelfile.RunsCommands: 0, modelfile.CanRunCode: 1, modelfile.Unclear: 2, modelfile.DataOnly: 3}
	sort.SliceStable(w.Models, func(i, j int) bool {
		ci, cj := strings.HasPrefix(w.Models[i].Signed, "A signature lists it, and"), strings.HasPrefix(w.Models[j].Signed, "A signature lists it, and")
		if ci != cj {
			return ci
		}
		return rank[w.Models[i].Risk] < rank[w.Models[j].Risk]
	})

	var servers []mcpconfig.Server
	if a.Facts != nil {
		servers = a.Facts.MCP
	}
	if len(have) == 0 && len(w.Models) == 0 && len(servers) == 0 {
		return nil
	}
	w.NotRead = notRead
	for _, k := range []aiKind{aiServe, aiFramework, aiAgent, aiMCP, aiExec, aiGuard, aiVector, aiTool} {
		w.Software = append(w.Software, have[k]...)
	}
	serves, agent := len(have[aiServe]) > 0, len(have[aiAgent]) > 0 || len(have[aiMCP]) > 0 || len(have[aiExec]) > 0 || len(servers) > 0
	switch {
	case serves:
		w.What = "This image serves AI models: it answers requests by running a model."
	case len(have[aiFramework]) > 0:
		w.What = "This image runs AI models: it contains a framework for building or running them."
	case len(have[aiAgent]) > 0:
		w.What = "This image is an application built on AI models: it sends text to a model and uses what comes back."
	case len(have[aiMCP]) > 0 || len(have[aiExec]) > 0:
		w.What = "This image gives AI models tools: things a model can ask it to do."
	case len(have[aiGuard]) > 0:
		w.What = "This image is a guardrail: it checks what goes into AI models and what comes out."
	case len(have[aiVector]) > 0:
		w.What = "This image works with a vector database, which is how documents are given to an AI model."
	case len(have[aiTool]) > 0:
		w.What = "This image contains tools for working with AI models."
	case len(servers) > 0:
		w.What = "This image holds the settings of an AI application: they say which tools a model is given."
	default:
		w.What = "This image contains AI model files."
	}
	if n := len(w.Models); n > 0 && (len(have) > 0 || len(servers) > 0) {
		w.What += " It contains " + plural(n, "model file", "model files") + "."
	}
	if n := len(servers); n > 0 && len(have) > 0 {
		w.What += " Its settings give a model " + plural(n, "MCP server", "MCP servers") + " to use."
	}
	scanned := len(at.runs) > 0
	add := func(layer, title string, st AIStatus, finding, do, guidance string) {
		w.Review = append(w.Review, AICheck{Layer: layer, Title: title, Status: st, Label: st.Label(), Finding: finding, Do: do, Guidance: guidance})
	}

	// Supply chain: can a model file run code?
	const pickleGuide = "Coalition for Secure AI: replace pickle with a format that cannot carry code. Its risk map calls this Malicious Loader/Deserialization"
	const safer = "safetensors, GGUF or ONNX"
	var pickles string
	if w.CanRunCode > 0 {
		pickles = plural(w.CanRunCode, "model file is", "model files are") + " in a format that can run code when loaded (Python pickle)."
		if notRead < w.CanRunCode {
			pickles += " Krino read what it could and saw nothing dangerous. That is not proof they are safe: a pickle can hide what it does."
		}
		if notRead > 0 {
			pickles += fmt.Sprintf(" %d could not be read, so what they would run was not checked.", notRead)
		}
	}
	const trusted = "Load model files only from sources you trust, and where you can, use a format that cannot carry code: " + safer + "."
	switch {
	case w.RunsCommands > 0:
		also, do := "", "Treat this as you would malware found in the image. Do not load the file, find out where it came from, and rebuild the image without it."
		if pickles != "" {
			also, do = " A further "+pickles, do+" "+trusted
		}
		add(layerSupply, "Code inside model files", AIActNow,
			fmt.Sprintf("%s would run commands when loaded: %s.", plural(w.RunsCommands, "model file", "model files"), sample(runs, 3))+also, do, pickleGuide)
		w.Review[len(w.Review)-1].unnamed = plural(w.RunsCommands, "model file", "model files") + " would run commands when loaded." + also
	case w.CanRunCode > 0:
		add(layerSupply, "Code inside model files", AIAttention, pickles, trusted, pickleGuide)
	case len(w.Models) > 0:
		add(layerSupply, "Code inside model files", AIInPlace,
			"All "+plural(len(w.Models), "model file is", "model files are")+" in formats that hold numbers and settings, not code.", "", pickleGuide)
	case serves || len(have[aiFramework]) > 0:
		add(layerSupply, "Code inside model files", AIUnknown,
			"There are no model files in this image, so its models are downloaded or mounted when it starts. Krino has not seen them.",
			"Find out where they come from. Fetch each by its digest, not by a name that can be pointed somewhere else, and prefer a format that cannot carry code: "+safer+".", pickleGuide)
	}

	// Supply chain: is there proof of where the models came from?
	if n := len(w.Models); n > 0 {
		const signGuide = "Coalition for Secure AI: Signing ML Artifacts, built on OpenSSF Model Signing"
		who := signer(sigs)
		verify := "Krino compared the files with the signature. It did not check who signed it" + who + ". Check that with the signing tool and the identity or key you expect before relying on it."
		switch {
		case w.Changed > 0:
			rest := ""
			if unsigned > 0 {
				rest = " " + upperFirst(plural(unsigned, "other model file has", "other model files have")) + " no signature at all."
			}
			add(layerSupply, "Model signatures", AIActNow,
				fmt.Sprintf("%s different from what the signature in the image says was signed: %s. Either the file was changed after signing, or the signature belongs to another version.", plural(w.Changed, "model file is", "model files are"), sample(changed, 3))+rest,
				"Find out which. Until then, do not treat the model as the one that was approved.", signGuide)
			w.Review[len(w.Review)-1].unnamed = plural(w.Changed, "model file is", "model files are") + " different from what the signature in the image says was signed." + rest
		case signedOK == n:
			add(layerSupply, "Model signatures", AIPresent,
				"Every model file is listed in a signature and matches it.", verify, signGuide)
		case signedOK > 0:
			add(layerSupply, "Model signatures", AIAttention,
				fmt.Sprintf("%d of the %d model files %s a signature that matches. %s no signature.", signedOK, n, hasHave(signedOK), upperFirst(plural(n-signedOK, "has", "have"))),
				"Sign the rest when they are built. "+verify, signGuide)
		default:
			add(layerSupply, "Model signatures", AIAttention,
				"No signature was found for "+allOf(n, "the model file", "model files")+". Nothing in the image proves who made "+itThem(n)+" or that "+itThey(n)+" unchanged.",
				"Sign models when they are built and check the signature before deploying. In the meantime, Krino recorded the SHA-256 of each file below: pin to those.", signGuide)
		}
	}

	// Supply chain: known vulnerabilities, which the rest of the report covers.
	if at.fixNow > 0 {
		add(layerSupply, "Known vulnerabilities", AIAttention,
			plural(at.fixNow, "vulnerability in this image needs", "vulnerabilities in this image need")+" dealing with now.",
			"They are listed under “What to do first”.", "Coalition for Secure AI risk map: Vulnerability Management, Insecure Integrated Component")
	} else {
		add(layerSupply, "Known vulnerabilities", AIInPlace,
			"None of the known vulnerabilities in this image needs dealing with now.", "", "Coalition for Secure AI risk map: Vulnerability Management")
	}

	// Safeguards: is anything checking what goes in and what comes out?
	w.guards = have[aiGuard]
	if serves || agent || len(have[aiGuard]) > 0 {
		const guardGuide = "Open Secure AI Alliance: Safeguards. Coalition for Secure AI risk map: Input and Output Validation and Sanitization, against Prompt Injection and Sensitive Data Disclosure"
		if len(have[aiGuard]) > 0 {
			add(layerGuards, "Guardrails on prompts and answers", AIPresent,
				"Guardrail software is in this image: "+sample(names(have[aiGuard]), 4)+".",
				"An image does not show whether every request passes through it, or what it is set to stop. Ask to see its rules, and a test that shows it blocking something.", guardGuide)
		} else {
			w.wantsGuard = true
			add(layerGuards, "Guardrails on prompts and answers", AIUnknown,
				"No guardrail software was found in this image. That does not mean there is none: a guardrail is often a separate service in front of the model.",
				"Find out what checks this workload's prompts and answers for injected instructions, leaked secrets or personal data, and output that must not reach a user or another system. If nothing does, add it.", guardGuide)
		}
	}

	// Tools: what can a model make this workload do?
	if agent {
		const toolGuide = "Coalition for Secure AI: Model Context Protocol Security, and Principles for Secure-by-Design Agentic Systems (bounded and resilient). Risk map: Rogue Actions, Agent Permissions"
		do := "List every tool it offers a model. Give each the least access that works, read-only where it can be. Require a person's approval for anything that cannot be undone, and log every call. The limits have to be enforced outside the model: text can talk a model out of a rule."
		var parts []string
		if len(have[aiMCP]) > 0 {
			parts = append(parts, "it uses the Model Context Protocol, which gives a model tools it can call ("+sample(names(have[aiMCP]), 3)+")")
		}
		if len(have[aiExec]) > 0 {
			parts = append(parts, "it contains software that runs code a model writes, or lets one drive a browser ("+sample(names(have[aiExec]), 3)+")")
		}
		w.Servers = mcpReview(servers, func(layer, title string, st AIStatus, finding, unnamed, do, guidance string) {
			add(layer, title, st, finding, do, guidance)
			w.Review[len(w.Review)-1].unnamed = unnamed
		})
		if len(parts) > 0 {
			add(layerTools, "Tools a model can use", AIAttention,
				"A model can act through this image: "+strings.Join(parts, ", and ")+". Krino cannot see which tools are switched on or what each is allowed to do.", do, toolGuide)
		} else if len(servers) == 0 {
			add(layerTools, "Tools a model can use", AIUnknown,
				"It is built on a framework that can give a model tools. An image does not show which, if any, are switched on.", do, toolGuide)
		}
	}

	// Tools: what credentials and cluster permissions does it hold?
	const idGuide = "Coalition for Secure AI: Zero Trust for AI Systems (remove broad service identities from agents). Risk map: Agent Credential Isolation"
	if scanned {
		var risks, accounts []string
		token, unknown, secrets := false, false, 0
		for _, r := range at.runs {
			secrets = max(secrets, len(r.Secrets))
			if id := r.Identity; id != nil {
				if !id.Known {
					unknown = true
				}
				if id.TokenMounted {
					token = true
					accounts = appendUnique(accounts, id.ServiceAccount)
					for _, x := range id.Risks {
						risks = appendUnique(risks, x)
					}
				}
			} else {
				unknown = true
			}
		}
		var s []string
		if secrets > 0 {
			s = append(s, "It is given "+plural(secrets, "secret", "secrets")+".")
		}
		switch {
		case len(risks) > 0:
			s = append(s, "Its service account ("+sample(accounts, 2)+") "+sample(risks, 3)+".")
			add(layerTools, "Access it holds", AIAttention, strings.Join(s, " "),
				"Whatever steers the model, or breaks into the container, gets this access. A model server or agent rarely needs to talk to the cluster: turn its token off (automountServiceAccountToken: false) unless it does, and remove what it does not use.", idGuide)
		case unknown:
			s = append(s, "Krino was not given the cluster's permission rules, so what its service account can do is not known.")
			add(layerTools, "Access it holds", AIUnknown, strings.Join(s, " "),
				"Scan with the permission rules included to check it.", idGuide)
		case token:
			s = append(s, "Its service account token is mounted, and Krino found nothing risky it can do with it.")
			add(layerTools, "Access it holds", AIInPlace, strings.Join(s, " "),
				"If it never talks to the cluster, turn the token off as well (automountServiceAccountToken: false).", idGuide)
		default:
			s = append(s, "It has no service account token to use against the cluster.")
			add(layerTools, "Access it holds", AIInPlace, strings.Join(s, " "), "", idGuide)
		}
	}

	// Environment: how is it contained?
	const boxGuide = "Open Secure AI Alliance: Environment (isolation independently verified). Coalition for Secure AI MCP Security: sandboxing and isolation"
	if scanned {
		var loose []string
		for _, r := range at.runs {
			if r.Privileged {
				loose = appendUnique(loose, "runs privileged (that is control of the node)")
			}
			if r.HostPID {
				loose = appendUnique(loose, "shares the node's process list")
			}
			if r.HostNetwork {
				loose = appendUnique(loose, "shares the node's network")
			}
			if len(r.HostPath) > 0 {
				loose = appendUnique(loose, "mounts directories from the node")
			}
			if len(r.AddedCapabilities) > 0 {
				loose = appendUnique(loose, "has extra Linux capabilities ("+sample(r.AddedCapabilities, 3)+")")
			}
			if r.RunAsRoot {
				loose = appendUnique(loose, "runs as root")
			}
		}
		if len(loose) > 0 {
			add(layerEnv, "Containment", AIAttention, "Where it runs, it "+join(loose)+".",
				"A flaw in the model software, a model file that runs code, or a model steered into misusing a tool all start from here. GPU access does not need root or a privileged container: run it as another user and remove what it does not need.", boxGuide)
		} else {
			add(layerEnv, "Containment", AIInPlace, "Where it runs, it is not root, not privileged, and has no access to its node.", "", boxGuide)
		}
	} else if t.RunsAs == "root" {
		add(layerEnv, "Containment", AIAttention, "The image's default user is root. Krino scanned the image, not where it runs, so the rest of its containment was not checked.",
			"AI images are often built to run as root, and GPU libraries do not need it. Run it as another user, and scan the cluster it runs in to check the rest.", boxGuide)
	} else {
		add(layerEnv, "Containment", AIUnknown, "The image's default user is not root. Krino scanned the image, not where it runs, so the rest of its containment was not checked.",
			"Scan the cluster it runs in to check it.", boxGuide)
	}

	// Environment: where can it connect?
	if scanned {
		const netGuide = "Open Secure AI Alliance SAFE: default-deny network egress and explicit target allowlists. Coalition for Secure AI: limits on external endpoints"
		none, some, unknown := 0, 0, 0
		for _, r := range at.runs {
			switch {
			case r.NetworkSelection != nil && r.NetworkSelection.Egress > 0:
				some++
			case r.NetworkSelection != nil || at.policiesRead:
				none++
			default:
				unknown++
			}
		}
		const why = "If the model is steered by text someone planted, an open network is how data leaves and how it reaches systems it was never meant to."
		switch {
		case none > 0:
			add(layerEnv, "Outgoing connections", AIAttention, "No network policy limits where it can connect.",
				why+" Add a policy that denies outgoing connections by default and allows only the addresses it needs.", netGuide)
		case some > 0:
			add(layerEnv, "Outgoing connections", AIPresent, "A network policy that restricts outgoing connections selects it. Krino counts such policies; it does not work out what they allow.",
				"Check that the policy allows only the addresses it needs.", netGuide)
		default:
			add(layerEnv, "Outgoing connections", AIUnknown, "Krino did not read this cluster's network policies, so it cannot say.",
				why+" Scan again with --include-network-policies, which needs permission to list them, or check by hand for a policy that denies outgoing connections by default.", netGuide)
		}
	}

	// Environment: who can reach it?
	if serves || agent {
		const reachGuide = "Coalition for Secure AI risk map: Application Access Management, against Model Exfiltration and Denial of ML Service"
		const login = "Model servers often start with no login. Check that this one asks for one, and limits how much one caller can ask of it."
		switch at.exposure {
		case asset.ExposureInternet:
			add(layerEnv, "Who can reach it", AIAttention, "It is reachable from the internet.", login, reachGuide)
		case asset.ExposureCluster:
			add(layerEnv, "Who can reach it", AIPresent, "It is reachable from inside the cluster only. Anything else running there can call it.", login, reachGuide)
		case asset.ExposureNone, asset.ExposureLocal:
			add(layerEnv, "Who can reach it", AIInPlace, upperFirst(exposureWords(at.exposure))+".", "", reachGuide)
		default:
			add(layerEnv, "Who can reach it", AIUnknown, "Krino scanned the image, not where it runs, so who can reach it is not known.", login, reachGuide)
		}
	}

	order := map[AIStatus]int{AIActNow: 0, AIAttention: 1, AIUnknown: 2, AIPresent: 3, AIInPlace: 4}
	sort.SliceStable(w.Review, func(i, j int) bool { return order[w.Review[i].Status] < order[w.Review[j].Status] })
	for _, c := range w.Review {
		if c.Status == AIActNow || c.Status == AIAttention {
			w.Check = append(w.Check, strings.TrimSpace(c.Finding+" "+c.Do))
		}
	}
	for _, r := range at.runs {
		if r.Namespace != "" {
			w.namespaces = appendUnique(w.namespaces, r.Namespace)
		}
	}

	// What no scan can see.
	ask := func(layer, q string) { w.Ask = append(w.Ask, AIQuestion{Layer: layer, Question: q}) }
	if serves || agent {
		ask(layerMonitor, "Are prompts, tool calls and answers recorded somewhere the workload itself cannot change, and is anyone told when it behaves unexpectedly?")
		ask(layerHuman, "Who can stop it, and how quickly? Is there a practised way to cut off its access and undo what it did?")
	}
	if agent {
		ask(layerHuman, "Which of its actions wait for a person to approve them? At the least, the ones that cannot be undone: deleting, paying, publishing, sending.")
		ask(layerAuthz, "When it acts for someone, is each action checked against what that person is allowed to do, by something outside the model? Do the credentials it uses expire?")
		ask(layerWorkflow, "Is there a limit on how many steps it can take, how long it can run and how much it can spend on one task?")
		ask(layerInstruct, "Are its system prompt and tool descriptions reviewed and versioned like code, and can only the right people change them?")
	}
	if serves || agent || len(have[aiFramework]) > 0 {
		ask(layerModel, "Has the model been tested with hostile input, in the languages it will be used in, and were the results acted on?")
		ask(layerHuman, "If it does something it should not, who is told, by when, and what evidence is kept? The Open Secure AI Alliance asks its members to tell those affected at once and to keep the prompts, tool calls and logs.")
	}
	return w
}

// tally sums a review up: how many controls stand where.
func tally(review []AICheck) (line string, urgent, attention int) {
	n := map[AIStatus]int{}
	for _, c := range review {
		n[c.Status]++
	}
	var parts []string
	for _, p := range []struct {
		s         AIStatus
		one, many string
	}{
		{AIActNow, "to act on now", "to act on now"},
		{AIAttention, "needs attention", "need attention"},
		{AIUnknown, "Krino cannot see", "Krino cannot see"},
		{AIPresent, "present but not proven", "present but not proven"},
		{AIInPlace, "in place", "in place"},
	} {
		if n[p.s] > 0 {
			parts = append(parts, plural(n[p.s], p.one, p.many))
		}
	}
	return strings.Join(parts, " · "), n[AIActNow], n[AIAttention]
}

// finishAI does what needs every workload in hand: looks for guardrails
// running beside each one, sums each review up, and puts the workloads
// with the most to act on first.
func finishAI(all []AIWorkload) {
	linkGuardrails(all)
	for i := range all {
		all[i].Tally, _, _ = tally(all[i].Review)
	}
	sort.SliceStable(all, func(i, j int) bool {
		_, ui, ai := tally(all[i].Review)
		_, uj, aj := tally(all[j].Review)
		if ui != uj {
			return ui > uj
		}
		return ai > aj
	})
}

// linkGuardrails looks, for each workload with no guardrail of its own,
// for one running beside it. It only applies to a cluster scan, where
// every image in a namespace has been seen.
func linkGuardrails(all []AIWorkload) {
	for i := range all {
		w := &all[i]
		if !w.wantsGuard || len(w.namespaces) == 0 {
			continue
		}
		// A guardrail counts for the namespaces it runs in, so a workload
		// that runs in several needs one in each.
		var beside, without []string
		for _, ns := range w.namespaces {
			found := false
			for j := range all {
				if j != i && len(all[j].guards) > 0 && slicesContains(all[j].namespaces, ns) {
					beside, found = appendUnique(beside, all[j].Target), true
				}
			}
			if !found {
				without = append(without, ns)
			}
		}
		for k := range w.Review {
			c := &w.Review[k]
			if c.Layer != layerGuards {
				continue
			}
			switch {
			case len(without) == 0:
				c.Status, c.Label = AIPresent, AIPresent.Label()
				c.Finding = "There is no guardrail software in this image, but a guardrail runs in the same namespace: " + sample(beside, 3) + "."
				c.Do = "Krino cannot see whether this workload's requests are sent through it. Ask to see how they are routed, and a test that shows it blocking something."
			case len(beside) > 0:
				c.Status, c.Label = AIAttention, AIAttention.Label()
				c.Finding = "A guardrail runs beside it in some of the namespaces it runs in, but not in " + sample(without, 3) + ". There, no guardrail software was found in this image or in any other image running. One may still exist elsewhere: in a gateway, another namespace or a hosted service."
				w.Check = append(w.Check, strings.TrimSpace(c.Finding+" "+c.Do))
			default:
				c.Status, c.Label = AIAttention, AIAttention.Label()
				c.Finding = "No guardrail software was found in this image, or in any other image running in its namespace. One may still exist elsewhere: in a gateway, another namespace or a hosted service."
				w.Check = append(w.Check, strings.TrimSpace(c.Finding+" "+c.Do))
			}
		}
		order := map[AIStatus]int{AIActNow: 0, AIAttention: 1, AIUnknown: 2, AIPresent: 3, AIInPlace: 4}
		sort.SliceStable(w.Review, func(a, b int) bool { return order[w.Review[a].Status] < order[w.Review[b].Status] })
	}
}

func slicesContains(in []string, s string) bool {
	for _, x := range in {
		if x == s {
			return true
		}
	}
	return false
}

// signer says who the signatures claim to be from, as a clause.
func signer(sigs []modelfile.Signature) string {
	for _, s := range sigs {
		switch {
		case s.SignedBy != "" && s.Issuer != "":
			return " (it says " + s.SignedBy + ", vouched for by " + s.Issuer + ")"
		case s.SignedBy != "":
			return " (it says " + s.SignedBy + ")"
		case s.WithKey:
			return " (it was made with a key and names no one)"
		}
	}
	return ""
}

// names shortens software labels to the part before the description.
func names(labels []string) []string {
	out := make([]string, 0, len(labels))
	for _, l := range labels {
		if i := strings.Index(l, ", "); i > 0 {
			l = l[:i]
		}
		out = append(out, l)
	}
	return out
}

func allOf(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return fmt.Sprintf("any of the %d %s", n, many)
}

func hasHave(n int) string {
	if n == 1 {
		return "has"
	}
	return "have"
}

func itThem(n int) string {
	if n == 1 {
		return "it"
	}
	return "them"
}

func itThey(n int) string {
	if n == 1 {
		return "it is"
	}
	return "they are"
}

func sample(in []string, n int) string {
	if len(in) <= n {
		return strings.Join(in, ", ")
	}
	return strings.Join(in[:n], ", ") + fmt.Sprintf(" and %d more", len(in)-n)
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + strings.TrimRight(s[1:], ".")
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.0f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", n)
}
