package sambalint;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import sambalint.SmbConf.Setting;

/** The checks. Each one reads settings from SmbConf and adds Findings. */
public final class Rules {

    public enum Severity { HIGH, MEDIUM, LOW }

    public record Finding(int line, Severity severity, String rule, String message) {}

    // Samba's yes/no words (lib/util/util.c set_boolean).
    private static final Set<String> TRUE = Set.of("yes", "true", "on", "1");
    private static final Set<String> FALSE = Set.of("no", "false", "off", "0");

    // Defaults of the yes/no options we check, from the smb.conf man page.
    private static final Map<String, Boolean> BOOL_DEFAULTS = Map.ofEntries(
            Map.entry("readonly", true), Map.entry("writable", false),
            Map.entry("guestok", false), Map.entry("guestonly", false),
            Map.entry("printable", false), Map.entry("widelinks", false),
            Map.entry("unixextensions", true), Map.entry("allowinsecurewidelinks", false),
            Map.entry("nullpasswords", false), Map.entry("encryptpasswords", true),
            Map.entry("lanmanauth", false));

    // Every protocol level below SMB2 is SMB1.
    private static final Set<String> SMB1 = Set.of("core", "coreplus", "lanman1", "lanman2", "nt1");

    private static final Set<String> MASKS = Set.of("createmask", "directorymask",
            "forcecreatemode", "forcedirectorymode");

    // Sharing these exposes the operating system itself, not user data.
    private static final List<String> SYSTEM_DIRS = List.of("/etc", "/root", "/boot", "/proc",
            "/sys", "/dev", "/bin", "/sbin", "/lib", "/usr", "/var");

    // A '#' or ';' after whitespace looks like a comment but is part of the value.
    private static final Pattern INLINE_COMMENT = Pattern.compile("\\s[#;]");

    private Rules() {}

    public static List<Finding> check(SmbConf conf) {
        List<Finding> out = new ArrayList<>();
        for (SmbConf.Problem p : conf.problems) {
            out.add(new Finding(p.line(), Severity.MEDIUM, "syntax", p.message()));
        }
        perLine(conf, out);
        global(conf, out);
        for (String share : conf.sections()) {
            if (!share.equals("global")) share(conf, share, out);
        }
        out.sort(Comparator.comparingInt(Finding::line));
        return out;
    }

    /** Checks that look at one line on its own. */
    private static void perLine(SmbConf conf, List<Finding> out) {
        Map<String, Setting> seen = new HashMap<>();
        for (Setting s : conf.settings) {
            Setting before = seen.put(s.section() + "/" + s.key(), s);
            if (before != null && !before.value().equals(s.value())) {
                out.add(new Finding(s.line(), Severity.LOW, "duplicate", "'" + s.rawKey()
                        + "' is also set on line " + before.line() + "; Samba uses this later one"));
            }
            if (INLINE_COMMENT.matcher(s.value()).find()) {
                // Samba has no inline comments, so the "comment" changes the value.
                // For a yes/no option that makes it invalid and Samba keeps the default.
                String effect = BOOL_DEFAULTS.containsKey(s.key())
                        ? "it is not a valid yes/no, so Samba ignores it and keeps the default ("
                          + yesNo(BOOL_DEFAULTS.get(s.key())) + ")"
                        : "Samba reads the comment as part of the value";
                out.add(new Finding(s.line(), Severity.MEDIUM, "inline-comment",
                        "smb.conf has no comments after a value; " + effect
                                + ". Put the comment on its own line"));
            } else if (BOOL_DEFAULTS.containsKey(s.key()) && bool(s.value()) == null) {
                out.add(new Finding(s.line(), Severity.MEDIUM, "bad-value", "'" + s.value()
                        + "' is not yes/no; Samba ignores it and keeps the default ("
                        + yesNo(BOOL_DEFAULTS.get(s.key())) + ")"));
            }
            if (MASKS.contains(s.key())) mask(s, out);
        }
    }

    private static void mask(Setting s, List<Finding> out) {
        int mode;
        try {
            mode = Integer.parseInt(s.value(), 8);
        } catch (NumberFormatException e) {
            out.add(new Finding(s.line(), Severity.MEDIUM, "bad-value",
                    "'" + s.value() + "' is not an octal mode like 0644"));
            return;
        }
        // 0002 is "others may write": any local user or service on the server.
        if (mode >= 0 && (mode & 0002) != 0) {
            out.add(new Finding(s.line(), Severity.MEDIUM, "world-writable", "'" + s.rawKey() + " = "
                    + s.value() + "' lets new files be written by every account on the server; drop the last digit to 4 or 5"));
        }
    }

    private static void global(SmbConf conf, List<Finding> out) {
        Setting min = conf.last("global", "serverminprotocol");
        if (min != null && SMB1.contains(lower(min))) {
            out.add(new Finding(min.line(), Severity.HIGH, "smb1", "'" + min.value()
                    + "' turns SMB1 back on: no pre-auth integrity and a history of remote-code bugs (EternalBlue). The default is SMB2_02"));
        }
        Setting max = conf.last("global", "servermaxprotocol");
        if (max != null && SMB1.contains(lower(max))) {
            out.add(new Finding(max.line(), Severity.HIGH, "smb1", "'" + max.value()
                    + "' limits the server to SMB1; modern Windows will not connect and old clients get no protection"));
        }

        Setting ntlm = conf.last("global", "ntlmauth");
        if (ntlm != null) {
            String v = lower(ntlm);
            if (v.equals("ntlmv1-permitted") || TRUE.contains(v)) {
                out.add(new Finding(ntlm.line(), Severity.HIGH, "ntlmv1", "NTLMv1 logins are allowed; "
                        + "their responses can be cracked back to the password hash. Use 'ntlm auth = ntlmv2-only'"));
            } else if (!v.equals("ntlmv2-only") && !v.equals("mschapv2-and-ntlmv2-only")
                    && !v.equals("disabled") && !FALSE.contains(v)) {
                out.add(new Finding(ntlm.line(), Severity.MEDIUM, "bad-value", "'" + ntlm.value()
                        + "' is not a value Samba knows for ntlm auth"));
            }
        }
        flagIfTrue(conf.last("global", "lanmanauth"), Severity.HIGH, "lanman",
                "LANMAN password hashes are allowed; they split the password in two halves and crack in minutes", out);
        flagIfTrue(conf.last("global", "nullpasswords"), Severity.HIGH, "null-passwords",
                "accounts with an empty password can log in", out);
        Setting enc = conf.last("global", "encryptpasswords");
        if (enc != null && Boolean.FALSE.equals(bool(enc.value()))) {
            out.add(new Finding(enc.line(), Severity.HIGH, "plaintext",
                    "passwords cross the network in plain text"));
        }

        Setting guest = conf.last("global", "maptoguest");
        if (guest != null && SmbConf.normalise(guest.value()).equals("badpassword")) {
            out.add(new Finding(guest.line(), Severity.MEDIUM, "map-to-guest", "a user who mistypes their "
                    + "password is let in as guest without being told; 'bad user' is the usual choice"));
        }
        Setting sec = conf.last("global", "security");
        if (sec != null && (lower(sec).equals("share") || lower(sec).equals("server"))) {
            out.add(new Finding(sec.line(), Severity.MEDIUM, "security", "'security = " + sec.value()
                    + "' was removed in Samba 4.0; use 'security = user' with 'map to guest' and 'guest ok'"));
        }
        Setting sign = conf.last("global", "serversigning");
        if (sign != null && (lower(sign).equals("disabled") || FALSE.contains(lower(sign)))) {
            out.add(new Finding(sign.line(), Severity.MEDIUM, "signing-off", "SMB signing is turned off, "
                    + "so traffic can be tampered with or relayed; leave it at the default"));
        }
    }

    private static void share(SmbConf conf, String share, List<Finding> out) {
        // Print queues take jobs, not files; guest access there is normal.
        if (effectiveBool(conf, share, "printable")) return;

        Setting where = writableSource(conf, share);
        boolean writable = where != null && isWritable(where);
        boolean guest = effectiveBool(conf, share, "guestok") || effectiveBool(conf, share, "guestonly");
        Setting guestLine = conf.effective(share, "guestonly");
        if (guestLine == null || !Boolean.TRUE.equals(bool(guestLine.value()))) guestLine = conf.effective(share, "guestok");
        int line = guestLine != null ? guestLine.line() : firstLine(conf, share);

        if (guest && writable) {
            out.add(new Finding(line, Severity.HIGH, "guest-write", "[" + share + "] lets anyone on the "
                    + "network write, change and delete files without a password"));
        } else if (guest) {
            out.add(new Finding(line, Severity.LOW, "guest-read", "[" + share
                    + "] can be read by anyone on the network without a password"));
        }

        Setting path = conf.last(share, "path");
        if (path != null && !path.value().contains("%")) {
            String p = path.value().length() > 1 ? path.value().replaceAll("/+$", "") : path.value();
            if (p.equals("/") || SYSTEM_DIRS.stream().anyMatch(d -> p.equals(d) || p.startsWith(d + "/"))) {
                out.add(new Finding(path.line(), writable ? Severity.HIGH : Severity.MEDIUM, "system-path",
                        "[" + share + "] shares " + p + ", part of the operating system"
                                + (writable ? ", and it is writable" : "")));
            }
        }

        Setting wide = conf.effective(share, "widelinks");
        if (wide != null && Boolean.TRUE.equals(bool(wide.value()))) {
            // Samba quietly turns wide links off while unix extensions are on,
            // unless "allow insecure wide links" overrides that.
            boolean active = !globalBool(conf, "unixextensions") || globalBool(conf, "allowinsecurewidelinks");
            out.add(active
                    ? new Finding(wide.line(), Severity.HIGH, "wide-links", "[" + share + "] follows symlinks "
                        + "out of the share, so a user who can make a link can read any file smbd can")
                    : new Finding(wide.line(), Severity.LOW, "wide-links", "'wide links' has no effect while "
                        + "unix extensions are on, but becomes a way out of the share if they are turned off"));
        }
    }

    /** The last of "writable" / "read only" for this share, falling back to [global]. */
    private static Setting writableSource(SmbConf conf, String share) {
        for (String section : List.of(share, "global")) {
            Setting w = conf.last(section, "writable");
            Setting r = conf.last(section, "readonly");
            if (w != null || r != null) {
                if (w == null) return r;
                if (r == null) return w;
                return w.line() > r.line() ? w : r;
            }
        }
        return null;
    }

    private static boolean isWritable(Setting s) {
        Boolean v = bool(s.value());
        if (v == null) return false; // invalid: Samba keeps the default, read only
        return s.key().equals("writable") ? v : !v;
    }

    private static void flagIfTrue(Setting s, Severity sev, String rule, String msg, List<Finding> out) {
        if (s != null && Boolean.TRUE.equals(bool(s.value()))) out.add(new Finding(s.line(), sev, rule, msg));
    }

    private static boolean effectiveBool(SmbConf conf, String share, String key) {
        Setting s = conf.effective(share, key);
        Boolean v = s == null ? null : bool(s.value());
        return v != null ? v : BOOL_DEFAULTS.get(key);
    }

    private static boolean globalBool(SmbConf conf, String key) {
        return effectiveBool(conf, "global", key);
    }

    private static int firstLine(SmbConf conf, String share) {
        for (Setting s : conf.settings) if (s.section().equals(share)) return s.line();
        return 0;
    }

    static Boolean bool(String value) {
        String v = value.toLowerCase(Locale.ROOT);
        if (TRUE.contains(v)) return true;
        if (FALSE.contains(v)) return false;
        return null;
    }

    private static String lower(Setting s) {
        return s.value().toLowerCase(Locale.ROOT);
    }

    private static String yesNo(boolean b) {
        return b ? "yes" : "no";
    }
}
