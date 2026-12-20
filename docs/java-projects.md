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

Use a trusted JDK 21 with the source launcher, Go as pinned in the module with dependencies already cached and the approved Apache Maven 3.9.11 binary distribution. The test uses its bundled Resolver libraries. No third-party distribution is included. In a disposable, isolated environment run the following from the checkout.

```sh
go test ./pkg/plan -run '^TestJava'
python3 -IB scripts/java_trial.py "$MAVEN_HOME"
```

The second command creates four inert JARs, runs the actual Maven resolver without remote repositories, checks POM and JAR digests, reads the selected resources through the Java classpath, restores the original graph and tests two rejection paths. It cross-checks both requests and locks against the Go planner. The controlled test has no customer source, CVE qualification, container build or application compatibility verdict.

For a separately approved single-module compile graph, reconstruct the proposal from authenticated inputs with `plan.CoordinateJava`. Export `JavaPlan.MavenRequest(false)` and `MavenRequest(true)` to the isolated resolver. Native resolution is unavailable for reactors and explicit scopes. The resolver receives normalized declarations in Maven order. No submitted project or plugin is run.

```sh
java -Xmx128m -cp "$MAVEN_HOME/lib/*" scripts/java_resolve.java "$APPROVED_REPOSITORY" <original.request >original.lock
java -Xmx128m -cp "$MAVEN_HOME/lib/*" scripts/java_resolve.java "$APPROVED_REPOSITORY" <candidate.request >candidate.lock
```

Use a separately verified read-only Maven repository without symlinks, writable scratch, no network or credentials and bounded CPU, memory, storage and runtime. Validate all descriptors including parents before admission. Use fresh private output paths. Reject failures and incomplete outputs. These comparison locks contain resolved coordinates with POM and JAR SHA-256 hashes. Supply both to `JavaPlan.CompareMavenLocks` with separately approved hashes keyed by exact coordinates. New, missing, unapproved or unexpectedly changed artifacts require a new review. Keep original signed inputs. Rebuild, test the application, compare independent inventories and reassess security before a separate release approval. Restore the previous image and lock set on regression, accounting for returning exposure. The console previews changes only. Automated Java image dispatch, native Gradle execution, application-specific tests and independent remediation qualification remain open.
