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
- It does not escalate privileges unless you tell it to. Everything runs as
  your normal user, and it stops if started as root.
- It does not publish the fixed image unless you set `krino_push_to`.
- It does not deploy anything. Rolling the fixed image out is your decision
  and your process.
- It does not change the original image.

It uses only modules that come with `ansible-core`, runs on the machine in
front of you, and needs no inventory and no extra collections.

## Running one

You need `ansible-core`, Podman, and `krino` on your PATH. Run it as your
normal user.

```
ansible-playbook fixes/fix-01-web-1.0.yml
```

## If escalated privileges are needed

By default nothing escalates. The playbook uses Podman as your own user
(rootless Podman), and the fixed image goes into your own Podman storage.

If Podman cannot work as your user on a machine, the playbook stops before
changing anything and tells you. You then have two choices:

- Ask an administrator to set up rootless Podman for your user. It needs
  entries for you in `/etc/subuid` and `/etc/subgid`.
- If an administrator has allowed you to escalate (with `sudo`, for
  example), keep running as yourself and turn on Ansible's `become`:

```
ansible-playbook fixes/fix-01-web-1.0.yml -e krino_become=true --ask-become-pass
```

With `krino_become=true`:

- Only the Podman steps escalate: build, save, your application check,
  naming the image, publishing, and clean-up.
- The scan still runs as you, and every file the playbook writes stays
  yours and private to you.
- The fixed image goes into root's Podman storage, not yours. The playbook
  says which at the end.

Krino never turns this on itself. Whether you may escalate is decided by
whoever administers the machine, through the usual `sudo` rules.

Starting the whole playbook as root is refused. An administrator who needs
that, inside a build container for example, can allow it with
`-e krino_allow_root=true`.

| Setting (`-e`) | What it does |
|---|---|
| `krino_fixed_image=NAME` | The name to give the fixed image. The default is a local name ending in `-fixed` |
| `krino_smoke_test='["/app/bin/server","--version"]'` | A command to run inside the fixed image, with no network. If it fails, the playbook stops |
| `krino_push_to=REGISTRY/REPO:TAG` | Publish the fixed image there once it has passed |
| `krino_build_options='["--build-arg","HTTPS_PROXY=http://proxy.example:3128"]'` | Extra options for `podman build`, for example a company proxy |
| `krino_bin=/path/to/krino` | Where Krino is, if it is not on your PATH |
| `krino_become=true` | Let the Podman steps escalate privileges. Off unless you set it |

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
| Red Hat UBI 9.4 minimal (`microdnf`) | 46 updated | 287 the fix was for | 0 of them left |

Every playbook passes `ansible-playbook --syntax-check` and `ansible-lint`
with no findings, and each one refused to run when started as root.

The UBI minimal run was done three ways, as an ordinary user created for
the test:

- **As that user, with no escalation.** Scan, playbook and rootless Podman
  all ran as the user. The fixed image was in the user's own storage.
- **As that user, with `krino_become=true`.** Only the Podman steps
  escalated through `sudo`. The scan ran as the user, the files stayed the
  user's, and the fixed image was in root's storage.
- **Started as root.** Refused, with a message saying how to escalate
  properly.

The first three images in the table were run as root with the
administrator override, before the ordinary-user test existed.

Not tested: `--ask-become-pass` with a real password (the test used a
`sudo` rule with no password), `yum` images, and publishing with
`krino_push_to`.
