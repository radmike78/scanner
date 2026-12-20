// Compile only the fixed, local test sources below. No source arguments,
// plugins, annotation processors, artifact downloads or build scripts.
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import javax.tools.*;

class TrialCompile {
    private static final String AMOUNT = """
        package lab;
        public final class Amount {
            public static String version() { return "%s"; }
            public static long total(long price, int count) {
                return Math.multiplyExact(price, count);
            }
        }
        """;

    private static final String CLIENT = """
        package lab;
        public final class Client {
            public static String version() { return "%s"; }
            public static String library() { return Amount.version(); }
            public static long quote(long price, int count) {
                return Math.addExact(Amount.total(price, count), count > 0 ? 75 : 0);
            }
        }
        """;

    private static final String APP = """
        package lab;
        public final class Ledger {
            public static void main(String[] args) {
                System.out.println(Client.version());
                System.out.println(Client.library());
                // Prices are integer cents. The negative control miscounts one item.
                System.out.println(Client.quote(125, %d));
                System.out.println(Client.quote(1050, 0));
                System.out.println(Client.quote(10001, 3));
                System.out.println(Client.quote(900000000, 8));
            }
        }
        """;

    public static void main(String[] args) throws Exception {
        String name, body;
        switch (args[0]) {
            case "lib:1.1.0", "lib:1.3.0" -> {
                name = "Amount";
                body = AMOUNT.formatted(args[0].substring(4));
            }
            case "client:1.0.0", "client:1.2.0" -> {
                name = "Client";
                body = CLIENT.formatted(args[0].substring(7));
            }
            case "normal", "negative" -> {
                name = "Ledger";
                body = APP.formatted(args[0].equals("normal") ? 2 : 1);
            }
            default -> throw new IllegalArgumentException();
        }
        var source = new SimpleJavaFileObject(URI.create("string:///lab/" + name + ".java"),
                                              JavaFileObject.Kind.SOURCE) {
            public CharSequence getCharContent(boolean ignore) { return body; }
        };
        Files.writeString(Path.of(name + ".java"), body);
        var javac = ToolProvider.getSystemJavaCompiler();
        var opts = List.of("-source", "21", "-target", "21", "-proc:none", "-implicit:none", "-g:none",
                           "-classpath", "inputs", "-d", "compiled");
        if (!javac.getTask(null, null, null, opts, null, List.of(source)).call())
            throw new IllegalStateException();
    }
}
