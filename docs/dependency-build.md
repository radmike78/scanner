# Build a Python or Node.js candidate offline

Krino can assemble a reviewed dependency update together with an application's own source files. It uses pip or npm in private scratch and compares the installed files to the approved artifacts. The worker never imports the application or runs its package scripts. The output remains on hold for separately authorized application tests and vulnerability reassessment.

## Existing pip projects

In Project review choose Python. Select either pyproject.toml and requirements.lock, or requirements.in with exactly one of requirements.txt and requirements.lock. Include constraints.txt if used. The manifest and constraints accept exact pins and [bounded ranges](pep621.md#raise-a-minimum-within-a-compatibility-range). The lock contains every direct and transitive dependency with one approved wheel hash each. Use lowercase normalized package names in sorted order, one per line with a final newline. The lock format is `package==1.2.3 --hash=sha256:<64 lowercase hexadecimal digits>`.

The worker verifies the approved graph, runs pip offline for both versions, compares the baseline lock byte for byte, regenerates the candidate lock under the original name and verifies wheel contents after installation. Missing or extra wheels, incompatible pins, noncanonical locks and ambiguous input are rejected. A plain requirements.txt without hashes can still be previewed alongside requirements.in but cannot authorize a build. Includes, environment markers, indexes, source distributions and arbitrary install options are unsupported. Do not strip real constraints to make a project fit.

## Select the inputs

1. Prepare the [approved project](project-resolve.md) on a dedicated, non-root Linux worker. Pin the runtime, dependency tools, original manifests, original lock and both dependency graphs. Require separate construction authorization for the reviewed source archive, application entry, runtime image and job fingerprint.
2. Submit a source-only tar archive. Use relative names such as src/app.py or src/app.js and select one nonempty file as the entry. Include Python files for pip or JavaScript files ending in .js, .cjs or .mjs for npm. Include all needed application modules. Leave out manifests, locks and dependencies. Krino obtains them exclusively from the approved job.
3. Inspect every file and dependency for private data and credentials before staging. The worker excludes unsafe paths, common key material, private configuration files and several credential patterns. Those checks cannot recognize every credential. Keep secrets, private package configuration, registry credentials, host sockets and unrelated data outside the worker.
4. Provide an approved, compatible Linux runtime containing /usr/local/bin/python3 or /usr/local/bin/node. The image entry uses that interpreter and the relative entry file in /opt/krino-app. Python receives that directory on PYTHONPATH. No install-time or startup-time download is required by the builder.

The source tar can contain up to 512 regular files, 1 MiB each and 4 MiB of data in a 5 MiB archive. The assembled application is bounded to 2,048 files, 16 MiB per file and 24 MiB total. The worker's stricter 4 MiB temporary file limit still applies to package extraction, caches and wheels. Scratch must also accommodate package archives, solver reports, metadata, installed files and the npm cache. Exceeded budgets, altered inputs, incompatible packages, obsolete research and unsupported forms hold the build.

## What the worker verifies

The trusted supervisor validates the approved archive and invokes scripts/application_build.py in isolated Python mode. This adapter applies the network-denying seccomp policy, invokes the existing offline resolver and passes its fresh receipt directly to dependency_build.build. The library is internal. It does not accept a browser-supplied receipt or independently grant permission. It rechecks the sealed job identity, source fingerprints, edit offsets, candidate hashes, lock hash and review expiry. Application source bytes stay outside the package-manager working directory.

**Python.** The worker handles reviewed static [PEP 621 projects](pep621.md) and pure py3-none-any wheels. Native pip solves the full graph first. Installation uses only the exact locally staged hash lock, with dependency discovery disabled during installation. The worker verifies each wheel's SHA-256, metadata and original RECORD file list, sizes and SHA-256 entries. It compares installed modules to those verified bytes. Generated launcher scripts, local installer markers and rewritten records stay out of the candidate. It retains the original wheel records for the packaged files. Native extensions, relocated wheel data, startup hooks and executable artifacts are unsupported.

**pnpm and Yarn Classic.** Use the [native lock workflow](node-projects.md#pnpm-and-yarn-classic) for supported single-manifest projects. The isolated builder verifies the native lock, installs the corresponding hoisted graph with npm and preserves the native lock.

**npm.** The worker supports the reviewed [npm graph](node-projects.md), including direct dependencies, transitives and supported workspaces. It populates an isolated npm cache from the approved SHA-512 tarballs. Native npm ci runs offline with scripts and binary links disabled. Only validated dependency metadata reaches npm. The returned tree includes the reviewed, updated manifests and regenerated lock. Package bytes must match the archives exactly. Krino verifies each declared workspace link created by npm, then copies the workspace files in place of that link in the candidate. Applications relying on link identity or build scripts require separate handling.

The worker returns a map of relative paths and bytes. The OCI packager writes ordinary read-only files, without executable permissions or symbolic links. Compare the candidate inventory with the signed build record. Never use a complete dependency installation alone to authorize release, assert vulnerability closure or infer application health.

## Regression checks

Use Python 3.11 or newer with pip, libseccomp.so.2, a trusted Node installation with standalone npm 11, and the seven read-only regression wheels pinned in deploy/automation/image/pythonlock.py.

```sh
KRINO_PEP621_WHEELS="$WHEELHOUSE" python3 -B scripts/test_dependency_build.py -v
```

The controls exercise a Python dependency and transitive update, an npm workspace and transitive update, altered edits and locks, unsafe files, invalid inventory and resource limits. The test applications deliberately fail if executed. Successful assembly demonstrates that tests of application behavior still belong to the next separately authorized stage.
