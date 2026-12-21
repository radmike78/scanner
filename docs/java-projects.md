# Review Java dependency changes

In **Project review**, select the Java project type. Select only sanitized, authorized POMs or Gradle inputs. Give each file its project-relative label and enter the exact group and artifact separated by a colon, current version and proposed supported version. Review the changes and any advisory holds. Saving a review does not authorize a build.

For a small example, save this fixture as `pom.xml`. Enter `lab:client` changing from 1.0.0 to 1.2.0 and `lab:lib` from 1.1.0 to 1.3.0. These are disposable test coordinates. The first pin changes a direct dependency. The second changes a managed constraint. A constraint alone cannot establish that the component is installed.

```xml
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>lab</groupId><artifactId>example</artifactId><version>1.0.0</version>
  <dependencyManagement>
    <dependencies>
      <dependency><groupId>lab</groupId><artifactId>lib</artifactId><version>1.1.0</version></dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency><groupId>lab</groupId><artifactId>client</artifactId><version>1.0.0</version></dependency>
  </dependencies>
</project>
```

## What the planner can read

* Maven accepts exact dependencies, local dependency management, explicit one-level modules, inheritance from the submitted root, literal version properties ending in `.version` and imports of a standalone BOM included as a reactor module. Include the entire supported reactor with its root and labels such as `app/pom.xml`. Changing a shared property requires matching targets for every consumer. Standard Maven schema headers, name, description, compiler level and encoding properties are accepted as inert metadata. The planner never downloads XML schemas. Compiler properties cannot double as dependency pins. Profiles, plugin execution, remote parents and chained imports are outside this grammar.
* Gradle accepts a single dependencies block with one exact implementation, api, compileOnly or runtimeOnly per line. For example use `dependencies { implementation("lab:client:1.0.0") }` in `build.gradle.kts`. The standard Java and Java Library plugin blocks, literal mavenCentral repository declaration and lockAllConfigurations are recognized in that order. Recognition never grants network access. Supply each module's matching `gradle.lockfile` if present. Uploaded scripts are never evaluated. Retained locks describe the baseline and must be regenerated in a separate approved native build. Review the generated locks with `JavaPlan.CompareGradleLocks`. It requires a lock per module, consistent configurations and only the expected version changes. It cannot establish Gradle artifact integrity. Require independently approved dependency verification metadata.
* Use up to 16 files of 128 KiB each within the console request budget. Changes require increasing three-part numeric releases. Conflicting pins, ambiguous inputs and unsupported syntax hold the proposal. Unreviewed dependencies outside the selected files remain unknown. Do not omit unsupported sections and apply fragment edits to other bytes.

## Build from a separately resolved Gradle lock

Select one root build.gradle or build.gradle.kts with gradle.lockfile under **Project review**. Use the Java type. Candidate construction supports one implementation graph with up to 32 plain JARs, including transitive dependencies. Every entry must appear in both `compileClasspath` and `runtimeClasspath` only. Use the JDK 21 source layout under `src/main/java`. Include the complete `gradle/libs.versions.toml` for supported literal catalog references. Multi-module Gradle builds remain review-only.

For example, if upgrading `lab:client` from `1.0.0` to `1.0.2` also changes its compile dependency `lab:lib` from `1.0.0` to `1.0.1`, enter **both** changes. The second appears as a transitive target. Only the client declaration or its catalog pin is edited. Never hand-edit the lock. Both sets of POMs must describe the exact reachable dependency graph. A missing or unrelated JAR, cycle, optional dependency, runtime-only scope, changed coordinate set, version conflict or unreviewed version change holds the build. A transitive change alone cannot authorize construction.

1. Review the proposed files, verify their digests and download the edited copies. Use the optional offline preparer below or independently regenerate the lock in an authorized isolated build environment with the project's pinned offline Gradle distribution and verified repository. Resolve compileClasspath and runtimeClasspath only. The isolated Krino worker does not run project Gradle scripts, wrappers or plugins. Its fixed descriptor and socket limits are preserved.
2. Choose **Verify an external Gradle lock** when current research permits the proposal. Select a minimal approved Maven-format repository with matching POM and JAR pairs for every original and candidate coordinate. Supply the regenerated gradle.lockfile separately, up to 96 KiB. Verify its provenance and toolchain with the originating operator. Krino compares lock content and artifacts without attesting to the external Gradle execution.
3. Prepare the private job and the source and runtime package using [the candidate build workflow](project-build.md). The candidate lock is embedded in job.json as candidate_lock. Use the repository layout from the [Maven instructions](project-resolve.md). Preserve the separate job and build authorization fingerprints.
4. In **Remediation**, compare the imported lock fingerprint and approval with the approved package. A separate reviewer authorizes verification or candidate construction. The worker revalidates the complete version delta, archive hashes, literal descriptors, class files and configuration set, then compiles the selected app using JDK 21 without annotation processors. It records the held image, JARs and installed target evidence. The lock verification receipt version 1.0 identifies the import contract.
5. Compare independent package inventories, run application tests, reassess and validate recovery before considering release. Run `python3 -B -m unittest discover -s scripts -p test_gradle_import.py` with JDK 21 and libseccomp for the controlled compilation test.

### Generate a lock with the optional offline preparer

Use **Verify an external Gradle lock → Request offline Gradle locks** after selecting the approved Maven repository. Save `gradle-request.json`. Confirm its fingerprint over a separate channel. The request contains private project declarations, SHA-256 values and the review. It cannot authorize construction. A Linux operator can prepare the lock on a dedicated Fedora workstation with Python 3.11+, rootless Podman 4.9+, cgroup v2 delegation and at least 2 CPUs and 2 GiB available.

Use an approved, preloaded Linux image with Java 21 in `/usr/bin`, Gradle 8.14.3 installed at `/opt/gradle`, `/usr/bin/env`, `/bin/sh`, tar and standard Unix utilities. Require an image without init scripts, credentials or external repositories. Verify the image ID against the operator's approved SHA-256 independently. For a local image assembled from reviewed media the Gradle 8.14.3 binary distribution ZIP has SHA-256 `bd71102213493060956ec229d946beee57158dbd89d0e62b91bca0fa2c5f3531`. Check that value with your distribution custodian. No image or distribution is fetched by this command.

Create a fresh private staging directory and copy in the approved request and dependency pairs. Use 0700 for directories and 0600 for files. Verify that the review and source provenance are approved before using the request pin. Do not use a project cache or grant access to a home directory.

```sh
umask 077
STAGED=$(mktemp -d)
install -m 600 "$REQUEST_FILE" "$STAGED/gradle-request.json"
cp -R "$REVIEWED_REPOSITORY" "$STAGED/repository"
find "$STAGED/repository" -type d -exec chmod 700 {} +
find "$STAGED/repository" -type f -exec chmod 600 {} +
./quickstart.sh gradle-lock --from-dir "$STAGED" --request-pin "$REQUEST_PIN" --approved-image "$IMAGE_ID"
sha256sum "$STAGED/gradle.lockfile"
```

Use the full local image ID including `sha256:`. Keep the printed request, image and lock hashes for review. The preparer checks the exact pinned POMs, JARs and before/after graphs, then streams a fixed build, sanitized coordinates and the reviewed repository subset to a fresh network-disabled container. The build writes both native locks with Gradle offline. No submitted Gradle code, wrapper, plugin, source or cache reaches the resolver. The preparer checks both locks against the requested versions before saving the candidate. It refuses to overwrite an existing lock. If held, check project support, the image, permissions, expiration and repository hashes before retrying in a fresh directory.

The separate container has no host mounts, no capabilities, a read-only root, 384 MiB of work space, 16 MiB of temporary storage, 1 GiB memory, 2 CPUs, 96 PIDs and a 120-second lifetime. Its descriptor limit is 512. The application worker retains its own 128-descriptor and socket restrictions. Return the generated `gradle.lockfile` and its digest, select the file in the same review, then choose **Prepare private job**. The worker independently verifies the imported lock and materials. The preparer's local output is unsigned. The approved job fingerprint binds the actual candidate lock bytes for the signed build.

To reproduce the synthetic offline tool test with Java 21, set `KRINO_GRADLE_TEST_ZIP` to the approved local ZIP and run `python3 -B -m unittest discover -s scripts -p test_gradle_lock.py -v`. This test exercises Gradle on fixed test data only. It does not verify Podman integration.

## Gradle projects with shared dependencies

Include the root file named `gradle/libs.versions.toml` together with each affected module, for example `app/build.gradle.kts` and `app/gradle.lockfile`. Use literal library entries and declare each reference once per module. Supply all consumers of the catalog. A reference shared by several libraries requires the same approved update for each. The planner edits the version at its byte offset once. Missing consumers, ambiguous aliases and mismatched dependency locks hold the proposal. No repository or build script is invoked.

```toml
[versions]
suite = "1.0.0"
[libraries]
ledger-client = { module = "lab:client", version.ref = "suite" }
ledger-lib = { module = "lab:lib", version.ref = "suite" }
```

```kotlin
plugins { java }
dependencyLocking { lockAllConfigurations() }
dependencies {
    implementation(libs.ledger.client)
    implementation(libs.ledger.lib)
}
```

## Offline Maven resolution

Use an isolated Linux account with a trusted JDK 21 including the source launcher and compiler module, Python 3.11+, OpenSSL 3, the pinned Go toolchain with dependencies already cached and an approved Apache Maven 3.9.11 binary distribution. Disallow external network access. No third-party distributions are included.

The trial pins the names and SHA-256 hashes of the 51 resolver classpath JARs in the Maven Central binary archive. The SHA-512 of the reviewed tarball is `bcfe4fe305c962ace56ac7b5fc7a08b87d5abd8b7e89027ab251069faebee516b0ded8961445d6d91ec1985dfe30f8153268843c89aa392733d1a3ec956c9978`. Mount verified libraries and scripts read-only. Keep scratch private. Run from an approved checkout and set RESULTS to a new absolute directory under a protected parent.

```sh
set -eu
umask 077
mkdir -m 700 "$RESULTS"
GOPROXY=off go test ./pkg/plan -run '^TestJava'
python3 -IB scripts/java_trial.py "$MAVEN_HOME" --evidence "$RESULTS/receipt" >"$RESULTS/run.json"
```

The console proposal does not grant permission to execute uploaded source. This fixed exercise compiles only the Ledger application and libraries embedded in `java_compile.java`. It submits normalized requests to the native offline resolver, compares the exact before and after POM edits, checks resolved hashes against the generated library inventory and uses the same bytecode to build self-contained executable JARs. It compiles the candidate twice to check reproducibility. Every phase launches a fresh JVM. Prices are integer cents. The expected four totals are 325, 0, 30078 and 7200000075. The negative control has the candidate dependencies but miscounts the first order and returns 200. The receipt records a quarantine decision. No artifact is eligible for release. Recovery reuses the exact original artifact, lock and transaction results.

Preserve the returned `pin` through a separate trusted channel. To verify the Ed25519 receipt, use that SHA-256 fingerprint of the public key in DER format. Verification hashes the delivered JARs without loading their code. The second command checks rejection of 17 substituted inputs and conclusions on disposable copies.

```sh
python3 -IB scripts/java_trial.py --verify "$RESULTS/receipt" --pin "$PIN" >"$RESULTS/replay.json"
cmp "$RESULTS/run.json" "$RESULTS/replay.json"
python3 -IB scripts/java_trial_checks.py "$RESULTS/receipt" "$PIN"
```

For a pre-provisioned worker, build the same planner test from the reviewed revision with `CGO_ENABLED=0 GOPROXY=off go test -c -o plan.test ./pkg/plan`. Mount it read-only at `/opt/krino/plan.test` and set `KRINO_JAVA_CHECK=/opt/krino/plan.test` instead of shipping a Go development environment. Every other override is rejected. Include the three trusted files `java_trial.py`, `java_compile.java`, `java_resolve.java` together. The optional output directory is published once. Omitting the evidence flag retains only the JSON result. Verification requires the full receipt.

These test coordinates are synthetic. Temporary local signatures protect the engineering record. This exercise cannot verify an actual vulnerability, production build, signed image, customer compatibility, Gradle execution or an independent security verdict.

## Resolve separately authorized projects

Use a worker isolated from all networks and credentials. Mount an authenticated Maven repository, toolchain and reviewed checkout read-only. Use an ephemeral private working directory with a quota, CPU and memory controls and a whole-job deadline. Allow up to 512 MiB for the staged artifacts, plus JDK and process scratch. Each resolver request has a 30-second timeout and a 128 MiB Java heap cap. Do not allow other tenants to write to these directories.

The worker accepts single-module compile dependencies and independent leaf modules in a local reactor. Parent management and supported local BOM imports apply within each leaf. Each module retains Maven declaration order and its own transitive inventory. Inter-module build dependencies, inherited direct dependencies and runtime scopes remain on hold for native resolution. The worker never runs project POMs, plugins or customer bytecode.

Build the replay helper from the approved checkout. First exercise the worker on an inert repository with two modules, a shared managed dependency and eight rejection checks. Run from the checkout root with a fresh private RESULTS directory, as above.

```sh
GOPROXY=off go test ./pkg/plan ./scripts/java_replay
GOPROXY=off go build -trimpath -o "$RESULTS/java-replay" ./scripts/java_replay
python3 -IB scripts/java_project_checks.py "$MAVEN_HOME" "$RESULTS/java-replay" >"$RESULTS/fixture.json"
```

For an actual job, an authorized reviewer must compare the inputs with the approved source and signed advisory review, verify vendor or repository provenance for every dependency, authorize the scope and deliver the exact job SHA-256 through a trusted channel. The hash alone grants no authority. Protect job files, which contain source material. Create a JSON object of at most 4 MiB with these three fields.

| Field | Contents |
| --- | --- |
| `review` | Complete Java project review returned by the local console API, including current research, exact edits and `maven_requests` or `maven_modules`. Holds or conflicts block the job. |
| `files` | Object mapping each reviewed project-relative path to its original bytes in standard padded base64. |
| `approved` | Object mapping each approved `group:artifact:version` to a two-element array of lowercase SHA-256 values, POM first, JAR second. Include the before and after dependency closure. |

Only literal release descriptors are supported. Use the standard local Maven layout with regular files, no links, at most 512 coordinates, 128 KiB per POM and 64 MiB per JAR. Remote parents, inherited package metadata, variable interpolation, custom repositories and plugins in repository descriptors are unsupported. Protect the replay binary like the resolver libraries.

```sh
python3 -IB scripts/java_project.py "$MAVEN_HOME" "$APPROVED_REPOSITORY" "$RESULTS/java-replay" "$JOB_SHA256" \
    <"$JOB_FILE" >"$RESULTS/resolution.json"
```

Reject any nonzero exit or incomplete response. The worker recomputes every edit and solver request with the Go planner. It stages only hash-matched artifacts and regenerates normalized original and candidate inventories with Apache Maven Resolver. Undeclared version changes, missing or new transitives and changed artifact hashes hold the job. The output includes the job digest, base64 candidate POMs, changed coordinates and per-module original and candidate inventories with POM and JAR hashes. Use those inventories for comparison only. Maven build locking requires separate tooling.

Keep original signed inputs. Rebuild, test the application, compare independent inventories and reassess security before a separate release approval. Restore the previous image and lock set on regression, accounting for returning exposure. Project review previews changes. The separate worker can resolve approved Maven graphs. Automated customer Java image dispatch, native Gradle execution, application-specific tests and independent remediation qualification remain open.

## Dispatch the approved project from the console

Use the [isolated project worker](project-resolve.md) when the analyst and reviewer need a shared decision record. The trusted working directory supplies `java-replay` and `apache-maven-3.9.11/`. Retain JDK 21, Python 3.11 or later, libseccomp and the verified classpath above. The operator supplies the reviewed job at `approved-project/job.json` and its selected local artifacts under `approved-project/repository/`. The project volume must contain no executables, toolchain or credentials. Restrict files to mode 0400 and directories to 0500. Reject links and other writable copies. Never derive a tool path from the project.

The isolated worker applies stricter limits than the separate resolver.

| Limit | Worker |
| --- | --- |
| Approved job | 4 MiB of JSON including base64 inputs |
| Source | Up to 16 POMs, 128 KiB per file, 1 MiB combined in the console |
| Reviewed changes | Up to 32 package targets |
| Repository | Up to 512 approved coordinates, 24 group name segments, 128 KiB per POM, 4 MiB per JAR, 48 MiB total |
| Native resolution | 30 seconds per distinct request, 110 seconds for the job, 128 open descriptors and a 128 MiB JVM heap |

Every job authenticates all 51 Maven libraries against their pinned hashes. Only the subset needed for offline resolution enters the Java classpath. The worker accepts compile graphs, replays the approved edits and checks the original and proposed inventory of each supported module. Keep unsupported graphs on hold. No network, customer build script or package lifecycle hook is needed.

The Maven result exposes only the job fingerprint, tool and version, candidate file fingerprints and paired module inventory fingerprints. The keys in `files` and `modules` are SHA-256 of the reviewed UTF-8 POM labels without a trailing newline. Each module value is the SHA-256 of the original inventory followed by the SHA-256 of the candidate inventory. To cross-check privately, hash the exact ASCII inventory strings from the separately approved resolver above, including each final newline. Compare the corresponding hashes and job identity. No source, JAR, package list or replacement lock is returned through this result. Keep the signed record tenant-scoped. The candidate still requires compilation, functional testing and separate security review.
