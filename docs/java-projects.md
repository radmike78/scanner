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

* Maven accepts exact dependencies, local dependency management, explicit one-level modules, inheritance from the submitted root, literal version properties ending in `.version` and imports of a standalone BOM included as a reactor module. Include the entire supported reactor with its root and labels such as `app/pom.xml`. Changing a shared property requires matching targets for every consumer. Profiles, plugin execution, remote parents and chained imports are outside this grammar.
* Gradle accepts a single dependencies block with one exact implementation, api, compileOnly or runtimeOnly per line. For example use `dependencies { implementation("lab:client:1.0.0") }` in `build.gradle.kts`. Supply each module's matching `gradle.lockfile` if present. Uploaded scripts are never evaluated. Retained locks describe the baseline and must be regenerated in a separate approved native build. Review the generated locks with `JavaPlan.CompareGradleLocks`. It requires a lock per module, consistent configurations and only the expected version changes. It cannot establish Gradle artifact integrity. Require independently approved dependency verification metadata.
* Use up to 16 files of 128 KiB each within the console request budget. Changes require increasing three-part numeric releases. Conflicting pins, ambiguous inputs and unsupported syntax hold the proposal. Unreviewed dependencies outside the selected files remain unknown. Do not omit unsupported sections and apply fragment edits to other bytes.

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

## Comparing separately approved graphs

For a separately approved single-module compile graph, reconstruct the proposal from authenticated inputs with `plan.CoordinateJava`. Export `JavaPlan.MavenRequest(false)` and `MavenRequest(true)` to the isolated resolver. Native resolution is unavailable for reactors and explicit scopes. The resolver receives normalized declarations in Maven order. No submitted project or plugin is run.

```sh
java -Xmx128m -cp "$MAVEN_HOME/lib/*" scripts/java_resolve.java "$APPROVED_REPOSITORY" <original.request >original.lock
java -Xmx128m -cp "$MAVEN_HOME/lib/*" scripts/java_resolve.java "$APPROVED_REPOSITORY" <candidate.request >candidate.lock
```

Use a separately verified read-only Maven repository without symlinks, writable scratch, no network or credentials and bounded CPU, memory, storage and runtime. Validate all descriptors including parents before admission. Use fresh private output paths. Reject failures and incomplete outputs. These comparison locks contain resolved coordinates with POM and JAR SHA-256 hashes. Supply both to `JavaPlan.CompareMavenLocks` with separately approved hashes keyed by exact coordinates. New, missing, unapproved or unexpectedly changed artifacts require a new review. Keep original signed inputs. Rebuild, test the application, compare independent inventories and reassess security before a separate release approval. Restore the previous image and lock set on regression, accounting for returning exposure. The console previews changes only. Automated Java image dispatch, native Gradle execution, application-specific tests and independent remediation qualification remain open.
