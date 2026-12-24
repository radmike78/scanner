# Java libraries and AI workloads

`krino assess` looks inside two kinds of thing that an ordinary package scan
passes over: the archives a Java application is shipped in, and the model
files an AI application loads.

## Java libraries

A Java application is usually one file with every library it uses packed
inside. A Spring Boot "fat jar" or a war holds dozens of other jars, and
those are where the vulnerabilities are. Log4Shell was in a file called
`log4j-core-2.14.1.jar` inside somebody else's application.

Krino opens `jar`, `war`, `ear` and Jenkins plugin (`hpi`, `jpi`) files, and
the archives nested inside them, and matches each library against the Maven
advisory data.

| How a library is identified | Examples |
|---|---|
| By the Maven coordinates it carries (`pom.properties`) | Log4j, Jackson, Netty, Guava, most libraries |
| By name, from a fixed list, when it is built without coordinates | Spring Framework, Spring Boot, Spring Security, Tomcat, Hibernate, Kotlin, Groovy, Bouncy Castle, Kafka, Lucene |
| Not at all | Reported as a gap, by file name |

A library Krino cannot identify is never passed over in silence. The report
lists it under "not everything could be checked", and a scan with gaps does
not pass `--fail-on`.

Version numbers are compared the way Maven compares them, so `32.0.0-jre` is
a release and `1.0.RELEASE` is the same as `1.0`.

Archives are untrusted input. Krino bounds the size of an archive it reads
(256 MiB), how much it expands from inside one (512 MiB), how deep nesting
goes (4 levels) and how many entries it looks at.

**Fixing a Java library** belongs in the application's own build: change the
version in the `pom.xml` or Gradle file and rebuild. The report lists the
options, smallest change first. There is no playbook for it, because Krino
does not have your source.

**Not covered yet:**

- Vulnerabilities in the Java runtime itself, when it was unpacked into
  the image and not installed as an operating system package. The runtime
  is found and listed, and Krino says whether its release line is still
  supported: see [Language runtimes](scanning.md#language-runtimes).
- Libraries with no coordinates that are not on the list. They are reported
  as gaps.
- Whether your application actually calls the vulnerable part of a library.

## AI workloads

An image that runs AI models is attacked through more than its packages.

- **Model files can carry code.** Several common model formats are Python
  "pickle" files. A pickle is a small program that the loader runs to
  rebuild the model, so a model file in that format can run anything the
  moment an application loads it. Models are routinely downloaded from
  public hubs and copied into images.
- **The address it answers on is a way in**, and model servers often start
  with no login.
- **An application that acts on a model's answer** can be steered by whoever
  writes the text the model reads.

### What Krino reports

An image is treated as an AI workload when it contains AI software or model
files. The report then has an **AI workloads** tab, and the image is marked
in "What was scanned".

| Reported | From |
|---|---|
| What the image is: serves models, runs models, or is an application built on them | The software found |
| The AI software in it | Python and Java packages (PyTorch, TensorFlow, vLLM, Hugging Face libraries, LangChain, client libraries, vector databases and others), and how the image starts (Ollama, Triton and other servers) |
| Every model file, with its size and format | File names in the image |
| Whether loading each one can run code | The format, and for pickle formats, the file's contents |
| A security review of how it is set up, and questions for its owner | The above, plus where the image runs if a cluster was scanned. See [AI security and guardrails](ai-security.md) |

Vulnerabilities in the AI software itself are found and explained like any
other, in the Vulnerabilities tab.

### Model files

| Format | Can loading it run code? |
|---|---|
| safetensors, GGUF, ONNX, TensorFlow Lite | No. These hold numbers and settings |
| Python pickle: `.pkl`, `.pt`, `.pth`, `.ckpt`, `.joblib`, `pytorch_model.bin` | Yes |
| Keras `.h5` and `.keras` | Yes, through custom layers. Krino does not read inside these |
| NumPy `.npy` | Only when it stores Python objects, which Krino checks |

For a pickle, Krino reads the file instruction by instruction to see what it
would import when loaded. It never loads or runs the file.

- **Would run commands.** The file imports something with no place in a
  model: running programs, opening connections, evaluating text. The report
  puts this first, marks it in red, and `--fail-on fix_now` fails. Treat it
  as malware found in the image.
- **Can run code, nothing dangerous seen.** The format allows it, and what
  Krino read looked like ordinary machine-learning code.
- **Can run code, not checked.** The file was larger than 256 MiB,
  compressed, or in a layout Krino does not read. Krino does not treat this
  as a pass: the summary says so, `--fail-on` fails, and `krino admit`
  refuses the image unless the policy says otherwise
  (`--unread-models`, see [admission](admission.md)).

Every model file is also fingerprinted (SHA-256) and compared with any
model signature shipped in the image. See
[AI security and guardrails](ai-security.md#model-signatures).

**Seeing nothing dangerous is not proof that a pickle is safe.** There are
known ways to hide what a pickle does, and no scanner catches all of them.
What Krino tells you reliably is which files are in a format that can run
code at all. The safe course is to load pickles only from sources you trust,
and to use a format that cannot carry code where you can.

### What Krino does not check

- **How a model behaves.** Whether it can be talked into something it should
  not do, what it was trained on, whether its answers are right. Those need
  tests against the running model.
- **GPU settings and model-serving objects in a cluster.** A cluster scan
  does not yet read GPU requests or KServe and OpenShift AI resources. An AI
  workload in a cluster is recognised from its image. What the cluster scan
  does review, such as privileges, permissions, network limits and
  guardrails, is in [AI security and guardrails](ai-security.md).
- **Models downloaded when the container starts.** Only files in the image
  are seen.

## Large images, and Ubuntu

Three limits used to stop many of these images being scanned at all. They
are fixed:

- **Large layers.** AI images have layers of many gigabytes. The limit on
  one layer was 2 GiB and is now 64 GiB. Layers are streamed, not stored.
- **Ubuntu.** Most AI images are built on Ubuntu, and no Ubuntu image could
  be scanned: Ubuntu's advisory data had outgrown the loader, and its
  release names were not matched. Krino now keeps only the image's own
  Ubuntu release in memory. The first Ubuntu scan in a run takes about a
  minute longer than other images.
- **systemd file names.** An image with systemd installed was refused
  because of a file name containing a backslash.

Fixes that Ubuntu ships only to Ubuntu Pro subscribers are not counted as
fixes an ordinary image is missing.

Linux kernel headers installed in an image match every kernel advisory
there is. A container runs on its host's kernel, so those are the host's to
fix. The report counts them separately from the headline and does not spell
each one out.

## What has been tested

| Image | Result |
|---|---|
| A Log4Shell demonstration image | 28 Java libraries found inside the fat jar. 211 vulnerabilities, where 89 were found before. Log4Shell, Spring4Shell and a Tomcat remote-code flaw are the top three, all "fix now" |
| `jenkins/jenkins` | 199 Java libraries, 107 Java findings. The archives that could not be identified were listed by name |
| `tomcat` on Ubuntu 22.04 | Tomcat's own libraries identified. 634 vulnerabilities, where the image could not be scanned before |
| `tensorflow/tensorflow` on Ubuntu 22.04 | Recognised as an AI workload. 926 vulnerabilities, with 10,158 kernel-header entries counted separately |
| `pytorch/pytorch` with CUDA, on Ubuntu 22.04 | Scanned in about three minutes with layers over 2 GiB, where it was refused before. 489 vulnerabilities, with 9,858 kernel-header entries counted separately |
| An MLflow image with model files added for the test | The pickle built to run a system command was flagged. The harmless pickle and PyTorch file were read and passed. The safetensors and GGUF files were listed as data only |

The pickle reader is tested against files written by Python's own pickle
module in every protocol version, including ones that would call
`os.system`, `subprocess` and `eval`.

Not tested: a model file hidden with a deliberate evasion technique, and
real multi-gigabyte model files.
