package sambalint;

import java.io.Console;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;

import sambalint.Rules.Finding;
import sambalint.Rules.Severity;

/** Command line: read one smb.conf (or stdin) and print findings. */
public final class Main {

    // smb.conf files are a few KB. The cap stops a wrong path (a log, a disk
    // image) from being read into memory whole.
    private static final int MAX_BYTES = 5 * 1024 * 1024;

    // Linux packages, FreeBSD and TrueNAS, Samba built from source, OpenWrt, then the current folder.
    private static final List<String> PLACES = List.of("/etc/samba/smb.conf", "/usr/local/etc/smb4.conf",
            "/usr/local/samba/etc/smb.conf", "/var/etc/smb.conf", "smb.conf");

    private static final String USAGE = """
            usage: java -jar sambalint.jar [--json] [smb.conf]
              Checks a Samba config and prints the fix for each problem. It changes nothing.
              No argument: looks for /etc/samba/smb.conf, the FreeBSD, source-build and OpenWrt
              places, then smb.conf in the current folder. '-' reads standard input.
              Exit code: 0 nothing found, 1 findings, 2 could not read the file.""";

    public static void main(String[] args) {
        System.exit(run(args));
    }

    static int run(String[] args) {
        boolean json = false;
        String path = null;
        for (String arg : args) {
            if (arg.equals("-h") || arg.equals("--help")) {
                System.out.println(USAGE);
                return 0;
            } else if (arg.equals("--json")) {
                json = true;
            } else if (arg.startsWith("--") || path != null) {
                return fail((path != null ? "one file at a time, not also " : "unknown option ") + arg + "\n" + USAGE);
            } else {
                path = arg;
            }
        }
        if (path == null) {
            path = PLACES.stream().filter(p -> Files.isRegularFile(Path.of(p))).findFirst().orElse(null);
            if (path == null) {
                return fail("found no config in " + String.join(", ", PLACES)
                        + "\ntry: java -jar sambalint.jar path/to/smb.conf"
                        + "\n'testparm' prints the path your server uses on its first line");
            }
        }

        SmbConf conf;
        try {
            conf = SmbConf.parse(path.equals("-") ? decode(System.in.readNBytes(MAX_BYTES + 1)) : readFile(Path.of(path)));
        } catch (IOException | InvalidPathException e) {
            return fail(e.getMessage());
        }
        List<Finding> findings = Rules.check(conf);
        List<String> notes = Rules.notes(conf);
        System.out.print(json ? json(path, findings, notes) : text(path, findings, notes, useColour()));
        return findings.isEmpty() ? 0 : 1;
    }

    private static int fail(String message) {
        System.err.println("sambalint: " + message);
        return 2;
    }

    // ---- reading ----

    private static String readFile(Path p) throws IOException {
        if (!Files.isRegularFile(p)) throw new IOException("not a file: " + p);
        if (!Files.isReadable(p)) throw new IOException("no permission to read " + p + " (try sudo)");
        try (var in = Files.newInputStream(p)) {
            return decode(in.readNBytes(MAX_BYTES + 1));
        }
    }

    // Old configs can hold Latin-1 letters in a comment. Those become '?' marks instead of an error.
    private static String decode(byte[] data) throws IOException {
        if (data.length > MAX_BYTES) throw new IOException("over 5 MB, not an smb.conf?");
        return new String(data, StandardCharsets.UTF_8);
    }

    // ---- printing ----

    static String text(String file, List<Finding> findings, List<String> notes, boolean colour) {
        StringBuilder b = new StringBuilder();
        for (Finding f : findings) {
            String sev = String.format("%-6s", f.severity());
            b.append(String.format("%5d  %s  %s [%s]\n", f.line(), colour ? paint(f.severity(), sev) : sev,
                    clean(f.message()), f.rule()));
            b.append("               fix: ").append(clean(f.fix())).append('\n');
        }
        if (!findings.isEmpty()) b.append('\n');
        for (String n : notes) b.append("note: ").append(clean(n)).append('\n');
        b.append("read ").append(clean(file)).append('\n');
        b.append(String.format("%d finding(s): %d high, %d medium, %d low\n", findings.size(),
                count(findings, Severity.HIGH), count(findings, Severity.MEDIUM), count(findings, Severity.LOW)));
        return b.toString();
    }

    private static long count(List<Finding> findings, Severity s) {
        return findings.stream().filter(f -> f.severity() == s).count();
    }

    private static String paint(Severity s, String text) {
        String code = switch (s) {
            case HIGH -> "1;31";
            case MEDIUM -> "1;33";
            case LOW -> "1;34";
        };
        return "\u001b[" + code + "m" + text + "\u001b[0m";
    }

    /** Colour only when a person is looking, never in a pipe or with NO_COLOR set. */
    private static boolean useColour() {
        String no = System.getenv("NO_COLOR");
        Console c = System.console();
        if (c == null || (no != null && !no.isEmpty())) return false;
        try {
            // Since Java 22 a console exists even in a pipe, and isTerminal() tells them apart.
            // Older versions do not have the method: there, having a console is the answer.
            return (Boolean) Console.class.getMethod("isTerminal").invoke(c);
        } catch (ReflectiveOperationException e) {
            return true;
        }
    }

    /** Text from the file without control codes that could change the terminal. */
    static String clean(String s) {
        return s.replaceAll("\\p{Cntrl}", "?");
    }

    static String json(String file, List<Finding> findings, List<String> notes) {
        List<String> items = findings.stream().map(f -> "{\"line\":" + f.line()
                + ",\"severity\":" + quote(f.severity().name().toLowerCase(Locale.ROOT)) + ",\"rule\":" + quote(f.rule())
                + ",\"message\":" + quote(f.message()) + ",\"fix\":" + quote(f.fix()) + "}").toList();
        return "{\"file\":" + quote(file) + ",\"findings\":[" + String.join(",", items) + "],\"notes\":["
                + String.join(",", notes.stream().map(Main::quote).toList()) + "]}\n";
    }

    private static String quote(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20 || c > 0x7e) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.append('"').toString();
    }
}
