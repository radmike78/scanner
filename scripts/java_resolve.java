// Offline comparison adapter for a normalized, single-module Maven request.
// Run only with a trusted, read-only repository inside the isolated worker.
// Uses Maven's resolver from Maven 3.9.11. Never run a submitted POM or plugin.
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import org.apache.maven.repository.internal.MavenRepositorySystemUtils;
import org.eclipse.aether.*;
import org.eclipse.aether.artifact.DefaultArtifact;
import org.eclipse.aether.collection.CollectRequest;
import org.eclipse.aether.graph.Dependency;
import org.eclipse.aether.repository.LocalRepository;
import org.eclipse.aether.resolution.*;
import org.eclipse.aether.util.repository.SimpleArtifactDescriptorPolicy;

class JavaResolve {
    private static String digest(Path file) throws Exception {
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || Files.size(file) > (64L << 20))
            throw new IOException();
        MessageDigest hash = MessageDigest.getInstance("SHA-256");
        try (InputStream in = Files.newInputStream(file)) {
            byte[] buf = new byte[16384];
            for (int n; (n = in.read(buf)) >= 0;) hash.update(buf, 0, n);
        }
        return HexFormat.of().formatHex(hash.digest());
    }

    private static void resolve(Path root) throws Exception {
        var system = MavenRepositorySystemUtils.newServiceLocator().getService(RepositorySystem.class);
        var session = MavenRepositorySystemUtils.newSession().setOffline(true)
            .setIgnoreArtifactDescriptorRepositories(true)
            .setArtifactDescriptorPolicy(new SimpleArtifactDescriptorPolicy(false, false));
        session.setLocalRepositoryManager(system.newLocalRepositoryManager(session, new LocalRepository(root.toFile())));
        var request = new CollectRequest();
        byte[] bytes = System.in.readNBytes(131073);
        if (bytes.length > 131072) throw new IOException();
        var lines = new String(bytes, StandardCharsets.US_ASCII).split("\n");
        if (lines.length > 512) throw new IOException();
        for (String line : lines) {
            if (line.length() > 256 || line.contains("..") || !line.matches("[DM] [a-zA-Z0-9][a-zA-Z0-9._-]*:[a-zA-Z0-9][a-zA-Z0-9._-]*:[0-9]{1,8}\\.[0-9]{1,8}\\.[0-9]{1,8}"))
                throw new IOException();
            var dep = new Dependency(new DefaultArtifact(line.substring(2)), line.startsWith("D ") ? "compile" : "");
            if (line.startsWith("D ")) request.addDependency(dep);
            else request.addManagedDependency(dep);
        }
        var result = system.resolveDependencies(session, new DependencyRequest(request, null));
        var rows = new TreeSet<String>();
        for (ArtifactResult item : result.getArtifactResults()) {
            var a = item.getArtifact();
            if (!item.isResolved() || !a.getExtension().equals("jar") || !a.getClassifier().isEmpty() ||
                a.isSnapshot() || rows.size() >= 256) throw new IOException();
            var jar = a.getFile().toPath().toRealPath();
            var pom = jar.resolveSibling(a.getArtifactId() + "-" + a.getVersion() + ".pom").toRealPath();
            if (!jar.startsWith(root) || !pom.startsWith(root)) throw new IOException();
            rows.add(a.getGroupId()+":"+a.getArtifactId()+":"+a.getVersion()+" "+digest(pom)+" "+digest(jar));
        }
        if (rows.isEmpty()) throw new IOException();
        for (String line : rows) System.out.println(line);
    }

    public static void main(String[] args) {
        try {
            if (args.length != 1) throw new IOException();
            resolve(Path.of(args[0]).toRealPath());
        } catch (Exception e) {
            System.err.println("Offline Maven resolution failed. Hold this candidate.");
            System.exit(1);
        }
    }
}
