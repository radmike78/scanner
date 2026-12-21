# Build a reviewed Java application offline

For a single Gradle implementation graph use [the operator-approved lock import](java-projects.md#build-from-a-separately-resolved-gradle-lock) and the same isolated JDK compilation and JAR checks below.

The isolated Java builder compiles authorized sources with the corrected dependencies and returns a runnable application JAR plus the original dependency JARs. It never starts the submitted application. Keep the result on hold until application and security tests succeed under separate authorization.

## Prepare a build

1. Complete the [Maven project review](java-projects.md) and [offline resolution](project-resolve.md). Keep the exact approved job, original POMs, artifact repository and the worker's fingerprint result together.
2. Approve the application source fingerprints, project digest, entry class, pinned Java toolchain and build scope together. A solver result alone does not authorize construction. Exclude credentials, unsupported resources and executable build hooks. If the application depends on excluded files, hold the build.
3. Supply UTF-8 Java source files with project-relative labels. For example, a single-module entry `store.Checkout` belongs at `src/main/java/store/Checkout.java`. In a reactor it can be at `web/src/main/java/store/Checkout.java`. Include every resolved leaf and its source files. POMs already come from the reviewed job. If repeated in the source set, they must match the original bytes exactly.
4. In the isolated worker, compare the resulting file fingerprints with a repeat build before application testing. Preserve the job, original and candidate inventory digests, source identities and toolchain identity for evidence.

## Worker contract

Use the same immutable, non-root, network-denied project worker with private scratch space, libseccomp, Python 3.11+ in isolated mode and a pinned Java 21 toolchain. Include both `jdk.compiler` and `jdk.jdeps`. Check them with `java --list-modules`. The worker needs the verified offline Maven distribution, trusted Go replay helper and staged `approved-project` directory. Apply outer CPU, storage, memory, process and wall-time limits to the whole worker. Each Java compilation or bytecode inspection has a 25-second deadline and a 128 MiB Java heap.

The trusted dispatcher calls `java_build.build(sources, job, result, entry)`. The source map contains authorized relative labels and bytes. The job is the decoded pinned job. The result comes from `project_resolve.resolve(pin)`. The builder rereads the pinned job, recomputes the candidate POMs and both inventories with the native resolver, and compares every fingerprint. The returned mapping is relative to `/opt/krino-app`.

| Output | Meaning |
| --- | --- |
| `application.jar` | Compiled classes for the selected module and a deterministic manifest pointing to the approved entry and dependency files |
| `lib/001.jar` and subsequent files | Verified dependency JARs from the selected candidate graph, ordered by resolved coordinates |

The eventual startup arguments are `["java","-jar","application.jar"]` in that directory. Run them only in separately approved application testing. No development tool or customer build plugin is needed in the candidate runtime.

## Supported inputs and holds

- The supported Maven subset covers one compile graph or independent leaves with local management. Each leaf compiles separately against its own resolved dependencies. Only the selected module ships. A missing dependency in any leaf blocks the build. Cross-leaf compilation, active Maven profiles, lifecycle hooks, annotation processing, generated sources, application resources and native extensions are unsupported.
- Java 21 is the default. Explicit levels 8, 11 and 17 require the matching platform signatures in the Java 21 toolchain. Inconsistent compiler levels, unsupported encodings and unavailable platform signatures hold the build.
- Up to 256 UTF-8 source entries may total 2 MiB, with 256 KiB per entry. Use conventional ASCII package and class paths. The entry must define a public static main method with a string array argument. The builder inspects compiled bytecode with javap without loading the class.
- Each graph supports up to 32 plain library JARs. Archive checks reject duplicate classes, agents, manifest class path extensions, plugin registration, links, nested archives, unsupported metadata and oversized content. Only standard class paths, restricted manifests, common license notices and Maven metadata are accepted. Expanded contents are bounded at 8,192 entries and 64 MiB per graph. The application JAR is limited to 4 MiB and all returned files to 24 MiB.
- Preserve the prior approved runtime image and configuration for recovery. Compare the exact installed dependency versions and file hashes, application transactions, restart behavior, security findings and rollback exposure before changing release status.

## Developer regression

Run `python3 -B -m unittest discover -s scripts -p test_java_build.py -v`. The native test runs only the fixed test program and compares repeat builds. Missing Java 21 modules or non-root Linux isolation cause a visible skip. This exercise does not establish customer compatibility or vulnerability closure.

For Maven projects using Java 8, the builder maps the legacy 1.8 spelling of source, target or java.version to javac --release 8. A literal compiler release must be 8. Conflicting levels stop construction. Use a complete JDK 21 including lib/ct.sym for previous target versions. A reduced runtime without those platform signatures cannot validate a Java 8 build.
