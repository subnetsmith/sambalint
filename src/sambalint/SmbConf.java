package sambalint;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads an smb.conf the way Samba's own parser (lib/util/tini.c) does,
 * keeping the line number of every setting.
 */
public final class SmbConf {

    /** One "name = value" line. key is the canonical name, rawKey what the file says. */
    public record Setting(String section, String key, String rawKey, String value, int line) {}

    /** A line Samba cannot use. */
    public record Problem(int line, String message, String fix) {}

    /** A [share]: the name as written, and the line it first appears on. */
    public record Share(String title, int line) {}

    // Samba has several spellings for the same parameter. Map them to one name
    // so a check on "writable" also sees "writeable" and "write ok".
    private static final Map<String, String> SYNONYMS = Map.ofEntries(
            Map.entry("public", "guestok"),
            Map.entry("onlyguest", "guestonly"),
            Map.entry("writeable", "writable"),
            Map.entry("writeok", "writable"),
            Map.entry("minprotocol", "serverminprotocol"),
            Map.entry("maxprotocol", "servermaxprotocol"),
            Map.entry("protocol", "servermaxprotocol"),
            Map.entry("createmode", "createmask"),
            Map.entry("directorymode", "directorymask"),
            Map.entry("printok", "printable"),
            Map.entry("directory", "path"),
            Map.entry("allowhosts", "hostsallow"),
            Map.entry("denyhosts", "hostsdeny"),
            Map.entry("smb1unixextensions", "unixextensions"));

    private static final Pattern NAME = Pattern.compile("\"([^\"]*)\"|[^\\s,;]+");

    public final List<Setting> settings = new ArrayList<>();
    public final List<Problem> problems = new ArrayList<>();
    /** Every share by its normalised name, in file order. */
    public final Map<String, Share> shares = new LinkedHashMap<>();

    public static SmbConf parse(String text) {
        SmbConf conf = new SmbConf();
        // Settings before the first [section] count as [global] in Samba.
        String section = "global";
        String[] lines = text.split("\r?\n", -1);
        for (int i = 0; i < lines.length; i++) {
            int lineNo = i + 1;
            String line = lines[i].strip();
            // Comments first: a comment that ends in a backslash does not swallow the next line.
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue;
            while (line.endsWith("\\") && i + 1 < lines.length) {
                line = (line.substring(0, line.length() - 1) + lines[++i]).stripTrailing();
            }
            line = line.replaceAll("\\s+", " ");

            if (line.startsWith("[")) {
                int end = line.indexOf(']');
                if (end < 0) {
                    conf.problems.add(new Problem(lineNo, "section header has no closing ']', so Samba cannot load the file",
                            "write " + line + "]"));
                    continue;
                }
                String title = line.substring(1, end).strip();
                section = normalise(title);
                if (section.equals("globals")) section = "global"; // Samba accepts both
                if (!section.equals("global")) conf.shares.putIfAbsent(section, new Share(title, lineNo));
                continue;
            }
            // Only the first '=' counts; the value may contain more.
            int eq = line.indexOf('=');
            if (eq < 0) {
                conf.problems.add(new Problem(lineNo, "no '=' on this line; Samba skips it without a warning",
                        "write it as 'name = value', or start it with # if it is a comment"));
                continue;
            }
            String rawKey = line.substring(0, eq).strip();
            if (rawKey.isEmpty()) {
                conf.problems.add(new Problem(lineNo, "nothing before the '=', so Samba cannot load the file",
                        "write it as 'name = value', or delete the line"));
                continue;
            }
            conf.settings.add(new Setting(section, canonical(rawKey), rawKey,
                    line.substring(eq + 1).strip(), lineNo));
        }
        return conf;
    }

    /** "Guest OK", "guestok" and "guest  ok" are the same name to Samba: case and spaces do not count. */
    static String normalise(String name) {
        return name.replaceAll("\\s+", "").toLowerCase(Locale.ROOT);
    }

    static String canonical(String rawKey) {
        String k = normalise(rawKey);
        return SYNONYMS.getOrDefault(k, k);
    }

    /** The names in a list value. Samba splits on spaces, commas and semicolons; quotes keep a name whole. */
    static List<String> names(Setting s) {
        List<String> out = new ArrayList<>();
        if (s == null) return out;
        Matcher m = NAME.matcher(s.value());
        while (m.find()) out.add((m.group(1) != null ? m.group(1) : m.group()).toLowerCase(Locale.ROOT));
        return out;
    }

    /** The last setting of key in section, or null. Later lines win in Samba. */
    public Setting last(String section, String key) {
        return last(section, key, Integer.MAX_VALUE);
    }

    private Setting last(String section, String key, int beforeLine) {
        Setting found = null;
        for (Setting s : settings) {
            if (s.section().equals(section) && s.key().equals(key) && s.line() < beforeLine) found = s;
        }
        return found;
    }

    /**
     * Share options set in [global] are the default for every share. Samba copies them
     * when it meets the share, so a [global] line further down does not reach it.
     */
    public Setting inherited(String share, String key) {
        Share s = shares.get(share);
        return last("global", key, s == null ? Integer.MAX_VALUE : s.line());
    }

    public Setting effective(String share, String key) {
        Setting s = last(share, key);
        return s != null ? s : inherited(share, key);
    }
}
