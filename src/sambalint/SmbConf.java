package sambalint;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Reads an smb.conf the way Samba's own parser (lib/util/params.c) does,
 * keeping the line number of every setting.
 */
public final class SmbConf {

    /** One "name = value" line. key is the canonical name, rawKey what the file says. */
    public record Setting(String section, String key, String rawKey, String value, int line) {}

    /** A line Samba skips with a warning. */
    public record Problem(int line, String message) {}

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
            Map.entry("smb1unixextensions", "unixextensions"));

    public final List<Setting> settings = new ArrayList<>();
    public final List<Problem> problems = new ArrayList<>();

    public static SmbConf parse(String text) {
        SmbConf conf = new SmbConf();
        // Settings before the first [section] count as [global] in Samba.
        String section = "global";
        String[] lines = text.split("\r?\n", -1);
        for (int i = 0; i < lines.length; i++) {
            int lineNo = i + 1;
            String line = lines[i].strip();
            // A trailing backslash joins the next line on, the usual Unix way.
            while (line.endsWith("\\") && i + 1 < lines.length) {
                line = line.substring(0, line.length() - 1) + lines[++i].strip();
            }
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue;

            if (line.startsWith("[")) {
                int end = line.indexOf(']');
                if (end < 0) {
                    conf.problems.add(new Problem(lineNo, "section header has no closing ']'; Samba skips it"));
                    continue;
                }
                section = normalise(line.substring(1, end));
                continue;
            }
            // Only the first '=' counts; the value may contain more.
            int eq = line.indexOf('=');
            if (eq <= 0) {
                conf.problems.add(new Problem(lineNo, "not a [section] or 'name = value' line; Samba skips it"));
                continue;
            }
            String rawKey = line.substring(0, eq).strip();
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

    /** The last setting of key in section, or null. Later lines win in Samba. */
    public Setting last(String section, String key) {
        Setting found = null;
        for (Setting s : settings) {
            if (s.section().equals(section) && s.key().equals(key)) found = s;
        }
        return found;
    }

    /** Share-level options set in [global] are the default for every share. */
    public Setting effective(String share, String key) {
        Setting s = last(share, key);
        return s != null ? s : last("global", key);
    }

    /** Every section name in file order, without repeats. */
    public List<String> sections() {
        List<String> out = new ArrayList<>();
        for (Setting s : settings) if (!out.contains(s.section())) out.add(s.section());
        return out;
    }
}
