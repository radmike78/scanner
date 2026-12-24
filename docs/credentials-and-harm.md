# Credentials and signs of harm

A version check finds software with a known flaw. It does not find a cloud
key somebody copied into an image, or a cryptocurrency miner somebody hid in
one. `krino scan` and `krino assess` look for both, in every image, with no
extra option.

What is found is shown in the report's **Credentials and harm** tab, and
comes first in the summary at the top.

## Credentials

Anyone who can pull an image can read every file in it. A credential in an
image is therefore known to everyone with pull access, and to anyone who
ever gets a copy.

Krino reads the image's settings files, scripts and key files, and reports:

| What | How it is recognised |
|---|---|
| Private keys (RSA, EC, OpenSSH, PGP, PuTTY) | The file's own header |
| AWS, Google, Azure storage, GitHub, GitLab, Slack, Stripe, npm, PyPI, SendGrid, Anthropic, OpenAI and Hugging Face keys | Each provider's published key format |
| Saved logins: `.git-credentials`, `.netrc`, a container registry login | The file and its form |
| An address with a password in it: `postgres://app:...@db` | The form of the address |
| A value named like a password in a settings file | The name, and a value that does not read like a word |

The first four are reported as **Replace it**: the form leaves no doubt. The
last is reported as **Check it**: Krino cannot tell a real password from a
made-up one, so it asks whoever owns the image.

Krino also looks in three places a look at the finished image misses:

- **Files deleted in a later build step.** Every layer of an image stays
  readable. A key that was copied in and then removed is still there. The
  report says "removed in a later layer, and still in the image".
- **The image's environment.** Values set with `ENV`.
- **The image's build history.** Values passed with `--build-arg` are
  recorded in the image for good.

### The value is never shown

Krino records where a credential is and what kind it is. The value itself is
not kept: it is not in the report, the JSON output, the store or any log.
A report can be shared without spreading the credential further.

### What to do about one

Replace it where it was issued, so that the copy in the image opens nothing.
Removing it from the image comes second, and is not enough by itself, because
copies of the old image exist. Then give the new credential to the container
when it starts, from a mounted secret or your platform's secret store.

## Signs of harm

Krino looks for a short list of things that have no ordinary reason to be in
an image:

| Sign | Why it matters |
|---|---|
| The address of a cryptocurrency mining pool | Miners are the most common thing hidden in public images |
| A program with the name of a known miner, or of the malware that installs one | The same |
| A command that hands a shell to another machine | A back door |
| PHP code that runs whatever a web request sends | A web shell |
| A start-up file that downloads a program and runs it | The image changes after it was checked |
| A setting that makes every program load an extra library | How a rootkit hides |
| The standard antivirus test file | Harmless. It is there so you can check that this works |

Each is reported as **Look now**.

## In a pipeline and at admission

- `krino assess --fail-on fix_now` (or `fix_soon`) exits non-zero when an
  image holds a credential whose form leaves no doubt, or any sign of harm.
- `krino admit` refuses such an image when it is enforcing, and warns when
  it is auditing. Set `block_on: none` to turn this off with the rest of the
  policy. See [admission](admission.md).

A value that only reads like a password does not fail a build or refuse an
image. It is a question for a person.

## What Krino does not do

- **It is not an antivirus.** It has no database of malware signatures and
  does not analyse programs. It looks for the handful of signs listed above.
  An image with none of them has not been shown to be clean.
- **It does not test a credential.** Krino never sends a key anywhere to see
  whether it works. A key that was already replaced is still reported.
- **It reads text, not programs.** A credential compiled into a program is
  not found.
- **It does not read everything.** Files over 1 MiB are skipped, and so are
  the directories that hold the operating system's own files and other
  people's libraries (`/usr/lib`, `/usr/share`, `node_modules`,
  `site-packages` and the like), where example keys and test fixtures would
  drown out anything real.
- **A commented-out line is not read as a setting.** Settings files keep
  their examples in comments.
- **Passwords are recognised by name.** A password stored under a name that
  does not say so, such as `X=`, is not found unless its form gives it away.

## How it was checked

The rules were run over eleven public images: UBI 9, Debian 12, Alpine 3.20,
Node 20, Python 3.12, nginx, PostgreSQL 16, Redis 7, WordPress, Jenkins and
Grafana. The first run reported seventeen things that were not credentials: a
table of file types in ImageMagick, comments in Apache and Grafana settings,
and class names in WordPress source code. Each became a test, and the rules
were tightened until none was reported. One finding is left, and it is real:
the PostgreSQL image holds the private key of the test certificate Debian
generates when a package is installed. It is reported as **Check it**.
