# Fix options and Ansible playbooks

Most scanners say "upgrade". That is the biggest change they could ask for,
and it is rarely the only way to close a vulnerability.

Krino lists the ways to deal with each fix, **smallest change first**, and
writes an Ansible playbook for the ones it can carry out. Nobody is pushed
to a bigger change than the one that closes the vulnerability.

```
bin/krino assess IMAGE                  # the report lists the options
bin/krino assess IMAGE --ansible fixes  # and writes playbooks into fixes/
```

## The options, smallest change first

For packages that come from the operating system:

| Option | How big a change | Krino can automate it |
|---|---|---|
| **Update only the affected packages**, in the image you already have | Smallest. One layer is added. The application is not touched | Yes, with a playbook |
| **Rebuild the application on the patched base image** | Small. Same release, current packages. This is the lasting fix | No: it needs your application's build. `krino autofix` compares and proposes it |
| **Move to a supported release** | Large. Offered only when the release you run is out of support | No |

Both of the first two take the vendor's own fixes for the release the image
already uses. Vendors such as Red Hat, Debian and Alpine carry security
fixes back to the versions in a release, so the software does not move to a
new version to be fixed. That is why these are low risk.

For a library your application's own build brings in (Python, Java, Node, Go):

| Option | How big a change |
|---|---|
| **A build of the version you are on, with the fix carried back** | Smallest, where a vendor offers one. Krino says it cannot confirm whether one exists |
| **Update by a patch release** (2.31.0 to 2.31.4) | Smallest |
| **Update by a minor release** (2.31 to 2.32) | Small |
| **Update to a new major version** (2.x to 3.x) | Large. Expect code changes |

Krino recommends the smallest option that removes the vulnerability and
that it knows is available.

When no fix has been published, the options are decisions and not changes:
watch for the vendor's fix, reduce the exposure meanwhile, remove the
package if nothing uses it, or record who accepted the risk and until when.
Reducing exposure is always marked as lowering the risk, not fixing it, and
never ranks above a real fix.

For each option the report says what it changes and what it leaves alone,
how likely it is to break something and why, how long it lasts, and what
you need to do it. Where Krino has no evidence it says "not known". It does
not guess "low".

## What a playbook does

`--ansible DIR` writes one playbook for each image with packages to update,
and a `README.md` that explains them. Each playbook:

1. Takes the exact image that was scanned, pinned by its digest.
2. Adds one layer that updates only the affected packages to the vendor's
   fixed builds.
3. Scans the result with Krino. It stops if any updated package still has a
   vulnerability with a fix, or if the update brought in a new urgent one.
4. Runs your own check of the application, if you give it one.
5. Only then gives the fixed image its name.

## What a playbook will not do

- **Krino writes playbooks. It never runs them.** A person reads one and
  runs it.
- It does not run as root and does not use `become`. It stops if started as
  root. An administrator can allow root with `-e krino_allow_root=true`.
- It does not publish the fixed image unless you set `krino_push_to`.
- It does not deploy anything. Rolling the fixed image out is your decision
  and your process.
- It does not change the original image.

It uses only modules that come with `ansible-core`, runs on the machine in
front of you, and needs no inventory and no extra collections.

## Running one

You need `ansible-core`, Podman, and `krino` on your PATH.

```
ansible-playbook fixes/fix-01-web-1.0.yml
```

| Setting (`-e`) | What it does |
|---|---|
| `krino_fixed_image=NAME` | The name to give the fixed image. The default is a local name ending in `-fixed` |
| `krino_smoke_test='["/app/bin/server","--version"]'` | A command to run inside the fixed image, with no network. If it fails, the playbook stops |
| `krino_push_to=REGISTRY/REPO:TAG` | Publish the fixed image there once it has passed |
| `krino_build_options='["--build-arg","HTTPS_PROXY=http://proxy.example:3128"]'` | Extra options for `podman build`, for example a company proxy |
| `krino_bin=/path/to/krino` | Where Krino is, if it is not on your PATH |

## After it has run

The fixed image is the old image plus one layer. It is bigger, and the fix
lasts only until the application is next built from its old base image,
which would bring the old packages back. At your next build, rebuild on the
current base image so the fix stays.

## What Krino cannot automate yet

- **Library updates** (Python, Java, Node, Go). The change belongs in your
  application's source and dependency file. The report lists the options.
- **Images with no package manager** (distroless and similar). There is
  nothing to update in place: rebuild on the current base.
- **Backported library builds**, for example from Red Hat and IBM's
  Lightwell service. Krino mentions the option where a fix exists only in a
  new major version, and says it cannot check whether one is available.
- **Rolling out** the fixed image to a cluster.
- **Hosts and virtual machines.** Playbooks are written for container
  images only.

## What has been tested

Playbooks were generated for real images and run from start to finish, and
the result was scanned again separately:

| Image | Packages | Before | After |
|---|---|---|---|
| Red Hat UBI 9.4 (`dnf`) | 75 updated | 775 vulnerabilities, 2 to fix now | 384, none with a published fix |
| `python:3.9-slim`, Debian 13 (`apt`) | 31 updated | 151 the fix was for | 0 of them left |
| `alpine:3.19` (`apk`) | 5 updated | 4 the fix was for | 0 of them left |

Every playbook passes `ansible-playbook --syntax-check` and `ansible-lint`
with no findings, and each one refused to run when started as root.

Not tested: running as an ordinary user. The test machine only had a root
account, so the runs used the administrator override. `microdnf` and `yum`
images produce the same playbook with a different command and were not run.
Publishing with `krino_push_to` was not run.
