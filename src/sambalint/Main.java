package sambalint;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import sambalint.Rules.Finding;
import sambalint.Rules.Severity;

/** Command line: read one smb.conf (or stdin) and print findings. */
public final class Main {

    // smb.conf files are a few KB. The cap stops a wrong path (a log, a disk
    // image) from being read into memory whole.
    private static final long MAX_BYTES = 5L * 1024 * 1024;

    private static final String USAGE = """
            usage: java -jar sambalint.jar <smb.conf>
              Reads a Samba config ('-' = standard input) and flags risky settings.
              Exit code: 0 nothing found, 1 findings, 2 could not read the file.""";

    public static void main(String[] args) {
        System.exit(run(args));
    }

    static int run(String[] args) {
        if (args.length != 1 || args[0].equals("-h") || args[0].equals("--help")) {
            System.err.println(USAGE);
            return 2;
        }
        String text;
        try {
            text = args[0].equals("-") ? readStdin() : readFile(Path.of(args[0]));
        } catch (IOException | java.nio.file.InvalidPathException e) {
            System.err.println("sambalint: " + e.getMessage());
            return 2;
        }

        List<Finding> findings = Rules.check(SmbConf.parse(text));
        for (Finding f : findings) {
            System.out.printf("%5d  %-6s  %-14s  %s%n", f.line(), f.severity(), f.rule(), f.message());
        }
        long high = findings.stream().filter(f -> f.severity() == Severity.HIGH).count();
        long medium = findings.stream().filter(f -> f.severity() == Severity.MEDIUM).count();
        long low = findings.size() - high - medium;
        System.out.printf("%n%d findings: %d high, %d medium, %d low%n", findings.size(), high, medium, low);
        return findings.isEmpty() ? 0 : 1;
    }

    private static String readFile(Path p) throws IOException {
        if (!Files.isRegularFile(p)) throw new IOException("not a file: " + p);
        if (Files.size(p) > MAX_BYTES) throw new IOException("file is over 5 MB, not an smb.conf? " + p);
        return Files.readString(p, StandardCharsets.UTF_8);
    }

    private static String readStdin() throws IOException {
        byte[] data = System.in.readNBytes((int) MAX_BYTES + 1);
        if (data.length > MAX_BYTES) throw new IOException("input is over 5 MB");
        return new String(data, StandardCharsets.UTF_8);
    }
}
