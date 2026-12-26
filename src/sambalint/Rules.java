package sambalint;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import sambalint.SmbConf.Setting;
import sambalint.SmbConf.Share;

/** The checks. Each one reads settings from SmbConf and adds Findings. */
public final class Rules {

    public enum Severity { HIGH, MEDIUM, LOW }

    public record Finding(int line, Severity severity, String rule, String message, String fix) {}

    // Samba's yes/no words (lib/util/util_str.c set_boolean).
    private static final Set<String> TRUE = Set.of("yes", "true", "on", "1");
    private static final Set<String> FALSE = Set.of("no", "false", "off", "0");

    // Defaults of the yes/no options we check, from the smb.conf man page.
    private static final Map<String, Boolean> BOOL_DEFAULTS = Map.ofEntries(
            Map.entry("readonly", true), Map.entry("writable", false),
            Map.entry("guestok", false), Map.entry("guestonly", false),
            Map.entry("printable", false), Map.entry("available", true),
            Map.entry("widelinks", false),
            Map.entry("unixextensions", true), Map.entry("allowinsecurewidelinks", false),
            Map.entry("nullpasswords", false), Map.entry("encryptpasswords", true),
            Map.entry("lanmanauth", false));

    // Every protocol level below SMB2 is SMB1.
    private static final Set<String> SMB1 = Set.of("core", "coreplus", "core+", "lanman1", "lanman2", "nt1");
    private static final Set<String> NTLMV1_ON = Set.of("ntlmv1-permitted", "yes", "true", "1");

    // Words Samba accepts for the options that take one of a few (lib/param/param_table.c).
    // Any other word stops Samba loading the file. Note "ntlm auth" takes yes and no but not on and off.
    private static final Set<String> PROTOCOLS = Set.of("default", "smb2", "smb3", "smb3_11", "smb3_10",
            "smb3_02", "smb3_00", "smb2_24", "smb2_22", "smb2_10", "smb2_02",
            "core", "coreplus", "core+", "lanman1", "lanman2", "nt1");
    private static final Map<String, Set<String>> CHOICES = Map.of(
            "serverminprotocol", PROTOCOLS,
            "servermaxprotocol", PROTOCOLS,
            "ntlmauth", Set.of("disabled", "ntlmv2-only", "no", "false", "0", "ntlmv1-permitted",
                    "yes", "true", "1", "mschapv2-and-ntlmv2-only"),
            "maptoguest", Set.of("never", "baduser", "badpassword", "baduid"),
            "security", Set.of("auto", "user", "domain", "ads"));

    private static final Set<String> LISTS = Set.of("validusers", "invalidusers", "readlist", "writelist",
            "adminusers", "hostsallow", "hostsdeny");

    private static final Set<String> MASKS = Set.of("createmask", "directorymask",
            "forcecreatemode", "forcedirectorymode");

    // Sharing these exposes the operating system itself, not user data.
    // /var and /var/lib only as a whole: /var/www or /var/lib/samba/printers are normal shares.
    private static final Pattern SYSTEM_PATH = Pattern.compile(
            "/|/(etc|root|boot|proc|sys|dev|bin|sbin|lib|lib64|var/log|var/lib/samba/private)(/.*)?"
            + "|/usr(/(?!local|home|share).*)?|/var(/lib(/docker)?)?");

    // A '#' or ';' after whitespace looks like a comment but is part of the value.
    private static final Pattern INLINE_COMMENT = Pattern.compile("\\s[#;]");
    private static final Pattern PATH_COMMENT = Pattern.compile("\\s[#;]\\s");
    // Samba reads the octal number at the start and ignores what follows it.
    private static final Pattern OCTAL = Pattern.compile("[0-7]{1,8}");

    private Rules() {}

    public static List<Finding> check(SmbConf conf) {
        List<Finding> out = new ArrayList<>();
        for (SmbConf.Problem p : conf.problems) {
            out.add(new Finding(p.line(), Severity.MEDIUM, "syntax", p.message(), p.fix()));
        }
        perLine(conf, out);
        global(conf, out);
        hosts(conf, "global", out);
        for (Map.Entry<String, Share> e : conf.shares.entrySet()) {
            hosts(conf, e.getKey(), out);
            share(conf, e.getKey(), e.getValue(), out);
        }
        out.sort(Comparator.comparingInt(Finding::line));
        return out;
    }

    /** Parts of the config that live somewhere else, so nothing here can be said about them. */
    public static List<String> notes(SmbConf conf) {
        List<String> out = new ArrayList<>();
        for (Setting s : conf.settings) {
            if (Set.of("include", "copy", "configfile", "configbackend").contains(s.key())) {
                out.add("line " + s.line() + ": '" + s.rawKey() + " = " + s.value() + "' is not followed. "
                        + "To check the full config: testparm -s | java -jar sambalint.jar -");
            }
        }
        return out;
    }

    /** Checks that look at one line on its own. */
    private static void perLine(SmbConf conf, List<Finding> out) {
        Map<String, Setting> seen = new HashMap<>();
        for (Setting s : conf.settings) {
            Setting before = seen.put(s.section() + "/" + s.key(), s);
            if (before != null && !before.value().equalsIgnoreCase(s.value()) && !s.key().equals("include")) {
                out.add(new Finding(s.line(), Severity.LOW, "duplicate", "'" + s.rawKey()
                        + "' is also set on line " + before.line() + "; Samba uses this later one",
                        "delete line " + before.line() + " or line " + s.line()));
            }
            value(s, out);
            typo(s, out);
            if (MASKS.contains(s.key())) mask(s, out);
        }
    }

    /** Values Samba cannot read, and comments that became part of a value. */
    private static void value(Setting s, List<Finding> out) {
        Matcher m = INLINE_COMMENT.matcher(s.value());
        String real = m.find() ? s.value().substring(0, m.start()).strip() : s.value();
        boolean comment = !real.equals(s.value());
        String moveComment = "write '" + s.rawKey() + " = " + real + "' and put the comment on its own line";

        boolean yesNo = BOOL_DEFAULTS.containsKey(s.key());
        Set<String> choices = CHOICES.get(s.key());
        if ((yesNo && bool(s.value()) == null) || (choices != null && !choices.contains(word(s)))) {
            if (comment) {
                out.add(new Finding(s.line(), Severity.MEDIUM, "inline-comment", "smb.conf has no comments after a value, "
                        + "so this value is '" + s.value() + "' and Samba cannot load the file", moveComment));
            } else if (s.key().equals("security")) {
                out.add(new Finding(s.line(), Severity.MEDIUM, "bad-value", "'security = " + s.value()
                        + "' is not in Samba 4, which cannot load the file",
                        "write 'security = user'; for open shares add 'map to guest = bad user' and 'guest ok = yes' in the share"));
            } else {
                out.add(new Finding(s.line(), Severity.MEDIUM, "bad-value", "'" + s.value() + "' is not a value Samba knows for '"
                        + s.rawKey() + "', so it cannot load the file",
                        "use " + (yesNo ? "yes or no" : choices == PROTOCOLS ? "SMB2_02, SMB2_10, SMB3_00 or SMB3_11"
                                : "one of: " + String.join(", ", s.key().equals("maptoguest")
                                        ? List.of("never", "bad user") : List.of("ntlmv2-only", "disabled")))));
            }
        } else if (LISTS.contains(s.key()) && comment) {
            out.add(new Finding(s.line(), Severity.MEDIUM, "inline-comment", "smb.conf has no comments after a value, "
                    + "so every word of this one counts as an entry in '" + s.rawKey() + "'", moveComment));
        } else if (s.key().equals("path") && PATH_COMMENT.matcher(s.value()).find()) {
            out.add(new Finding(s.line(), Severity.MEDIUM, "inline-comment", "smb.conf has no comments after a value, "
                    + "so Samba looks for a folder called '" + s.value() + "'", moveComment));
        }
    }

    /** "valid_users = alice" is ignored, which leaves the share open to every user. */
    private static void typo(Setting s, List<Finding> out) {
        if (!s.key().matches("[a-z0-9_-]*[_-][a-z0-9_-]*")) return;
        String known = SmbConf.canonical(s.key().replaceAll("[_-]", ""));
        if (BOOL_DEFAULTS.containsKey(known) || CHOICES.containsKey(known) || LISTS.contains(known)
                || MASKS.contains(known) || known.equals("forceuser")) {
            out.add(new Finding(s.line(), Severity.MEDIUM, "typo-name", "Samba does not know '" + s.rawKey()
                    + "' and ignores this line", "write '" + s.rawKey().replaceAll("[_-]", " ") + " = " + s.value() + "'"));
        }
    }

    private static void mask(Setting s, List<Finding> out) {
        Matcher m = OCTAL.matcher(s.value());
        if (!m.lookingAt()) {
            out.add(new Finding(s.line(), Severity.MEDIUM, "bad-value", "'" + s.value()
                    + "' is not an octal mode, so Samba cannot load the file", "write a mode like '" + s.rawKey() + " = 0755'"));
            return;
        }
        int mode = Integer.parseInt(m.group(), 8);
        // 0002 is "others may write": any local user or service on the server.
        if ((mode & 0002) != 0) {
            out.add(new Finding(s.line(), Severity.MEDIUM, "world-writable", "'" + s.rawKey() + " = " + s.value()
                    + "' lets every account on the server write to new " + (s.key().contains("directory") ? "folders" : "files"),
                    String.format("write '%s = %04o'", s.rawKey(), mode & ~0002)));
        }
    }

    private static void global(SmbConf conf, List<Finding> out) {
        Setting min = conf.last("global", "serverminprotocol");
        boolean smb1 = min != null && SMB1.contains(word(min));
        if (smb1) {
            out.add(new Finding(min.line(), Severity.HIGH, "smb1", "'" + min.value()
                    + "' turns the old SMB1 protocol back on, which lacks SMB3's encryption and its checks against tampering",
                    "delete this line (the default is SMB2_02)"));
        }
        Setting max = conf.last("global", "servermaxprotocol");
        if (max != null && SMB1.contains(word(max))) {
            out.add(new Finding(max.line(), Severity.HIGH, "smb1", "'" + max.value()
                    + "' stops the server offering anything newer than SMB1, which current Windows and Linux refuse by default",
                    "delete this line (the default is SMB3)"));
        }

        Setting ntlm = conf.last("global", "ntlmauth");
        boolean ntlmv1 = ntlm != null && NTLMV1_ON.contains(word(ntlm));
        if (ntlmv1) {
            out.add(new Finding(ntlm.line(), Severity.HIGH, "ntlmv1", "NTLMv1 logins are allowed; a recorded one "
                    + "can be cracked back to the password hash", "write 'ntlm auth = ntlmv2-only', or delete the line"));
        }
        Setting lanman = conf.last("global", "lanmanauth");
        if (isTrue(lanman)) {
            // Samba ignores lanman auth unless NTLMv1 is allowed too (lp_lanman_auth in loadparm.c).
            out.add(new Finding(lanman.line(), ntlmv1 ? Severity.HIGH : Severity.LOW, "lanman", ntlmv1
                    ? "LANMAN logins are allowed; they ignore upper and lower case and are easily cracked"
                    : "no effect now, but LANMAN logins switch on if 'ntlm auth' is ever set to yes", "delete this line"));
        }
        Setting nulls = conf.last("global", "nullpasswords");
        if (isTrue(nulls)) {
            out.add(new Finding(nulls.line(), Severity.HIGH, "null-passwords",
                    "accounts with an empty password can log in", "delete this line"));
        }
        Setting enc = conf.last("global", "encryptpasswords");
        if (enc != null && Boolean.FALSE.equals(bool(enc.value()))) {
            // Only SMB1 can ask for a plain-text password. With SMB2 every login just fails.
            out.add(new Finding(enc.line(), smb1 ? Severity.HIGH : Severity.MEDIUM, "plaintext", smb1
                    ? "SMB1 clients are asked to send their password in plain text"
                    : "every password login over SMB2 and SMB3 fails with this setting", "delete this line"));
        }

        Setting map = conf.last("global", "maptoguest");
        if (map != null && word(map).equals("badpassword")) {
            out.add(new Finding(map.line(), Severity.MEDIUM, "map-to-guest", "a user who mistypes their "
                    + "password is let in as guest without being told", "write 'map to guest = bad user'"));
        }
        Setting guest = conf.last("global", "guestaccount");
        if (guest != null && word(guest).equals("root")) {
            out.add(new Finding(guest.line(), Severity.HIGH, "root", "everyone who connects without a password acts as root",
                    "delete this line (the default is nobody)"));
        }
    }

    private static void share(SmbConf conf, String share, Share info, List<Finding> out) {
        // Print queues take jobs, not files. A share with 'available = no' cannot be opened at all.
        if (effectiveBool(conf, share, "printable") || !effectiveBool(conf, share, "available")) return;

        String name = "[" + info.title() + "]";
        String guestName = guestName(conf);
        boolean guest = guestAllowed(conf, share, guestName);
        Setting source = writableSource(conf, share);
        boolean writable = source != null && isWritable(source);

        if (guest) {
            // 'write list' and 'read list' overrule 'read only' for the names in them, guests included.
            boolean guestWrites = SmbConf.names(conf.effective(share, "writelist")).contains(guestName)
                    || (writable && !SmbConf.names(conf.effective(share, "readlist")).contains(guestName));
            Setting on = conf.effective(share, "guestonly");
            if (!isTrue(on)) on = conf.effective(share, "guestok");
            boolean limited = limitedHosts(conf, "global") || limitedHosts(conf, share);
            String who = limited ? "every address 'hosts allow' lets in" : "anyone on the network";
            if (guestWrites) {
                out.add(new Finding(on.line(), limited ? Severity.MEDIUM : Severity.HIGH, "guest-write",
                        name + " lets " + who + " add, change and delete files without a password",
                        "write 'guest ok = no' and 'valid users = <your user>', or 'read only = yes'"));
            } else {
                out.add(new Finding(on.line(), Severity.LOW, "guest-read",
                        name + " can be read by " + who + " without a password",
                        "if that is not what you want, write 'guest ok = no'"));
            }
        }

        Setting force = conf.effective(share, "forceuser");
        if (force != null && word(force).equals("root")) {
            out.add(new Finding(force.line(), writable || guest ? Severity.HIGH : Severity.MEDIUM, "root",
                    name + " does every file operation as root, whoever connects",
                    "write 'force user = <the user who owns the files>'"));
        }
        Setting admins = conf.effective(share, "adminusers");
        if (!SmbConf.names(admins).isEmpty()) {
            boolean guestIsAdmin = guest && SmbConf.names(admins).contains(guestName);
            out.add(new Finding(admins.line(), guestIsAdmin ? Severity.HIGH : Severity.MEDIUM, "root",
                    name + " gives " + admins.value() + " root rights on its files, whatever the file permissions say",
                    "use 'write list = " + admins.value() + "' if they only need to write"));
        }

        systemPath(conf, share, name, writable, out);
        wideLinks(conf, share, name, out);
    }

    private static void systemPath(SmbConf conf, String share, String name, boolean writable, List<Finding> out) {
        Setting path = conf.effective(share, "path");
        if (path == null) return;
        String p = path.value().replaceAll("^\"|\"$", "").replaceAll("/+", "/").replaceAll("(?<=.)/$", "");
        if (SYSTEM_PATH.matcher(p).matches()) {
            out.add(new Finding(path.line(), writable ? Severity.HIGH : Severity.MEDIUM, "system-path",
                    name + " shares " + p + ", part of the operating system" + (writable ? ", and it is writable" : ""),
                    "share only the folder you need, for example 'path = /srv/" + share.replaceAll("[^a-z0-9_-]", "") + "'"));
        }
    }

    private static void wideLinks(SmbConf conf, String share, String name, List<Finding> out) {
        Setting wide = conf.effective(share, "widelinks");
        if (!isTrue(wide)) return;
        // Samba quietly turns wide links off while unix extensions are on,
        // unless "allow insecure wide links" overrides that.
        boolean unix = effectiveBool(conf, "global", "unixextensions");
        boolean insecure = effectiveBool(conf, "global", "allowinsecurewidelinks");
        String fix = "write 'wide links = no'; to show another folder in the share, use a bind mount";
        // Unix extensions belong to SMB1, so clients can make links only while SMB1 is on.
        Setting min = conf.last("global", "serverminprotocol");
        if (unix && insecure && min != null && SMB1.contains(word(min))) {
            out.add(new Finding(wide.line(), Severity.HIGH, "wide-links", name + " follows links out of the share, "
                    + "and 'allow insecure wide links' lets clients make such links themselves", fix));
        } else if (unix && !insecure) {
            out.add(new Finding(wide.line(), Severity.LOW, "wide-links", "'wide links' has no effect while "
                    + "'unix extensions' is on, but opens a way out of " + name + " if that is turned off", "delete this line"));
        } else {
            out.add(new Finding(wide.line(), Severity.MEDIUM, "wide-links", name + " follows links out of the share, "
                    + "so a link made on the server can open any file the connected user may read", fix));
        }
    }

    // ---- what Samba makes of several settings together ----

    private static String guestName(SmbConf conf) {
        Setting s = conf.last("global", "guestaccount");
        return s == null || s.value().isEmpty() ? "nobody" : word(s);
    }

    /**
     * Can someone without a password open this share? 'guest only' is enough by itself (smbd
     * then makes everyone the guest), and the user lists apply to the guest account too.
     */
    private static boolean guestAllowed(SmbConf conf, String share, String guestName) {
        if (!effectiveBool(conf, share, "guestok") && !effectiveBool(conf, share, "guestonly")) return false;
        List<String> valid = SmbConf.names(conf.effective(share, "validusers"));
        return (valid.isEmpty() || valid.contains(guestName))
                && !SmbConf.names(conf.effective(share, "invalidusers")).contains(guestName);
    }

    /**
     * 'hosts allow' keeps others out only when 'hosts deny' is empty or denies everyone.
     * With any other deny list, an address on neither list gets in.
     */
    private static boolean limitedHosts(SmbConf conf, String section) {
        List<String> allow = SmbConf.names(conf.effective(section, "hostsallow"));
        List<String> deny = SmbConf.names(conf.effective(section, "hostsdeny"));
        return !allow.isEmpty() && !everyone(allow) && (deny.isEmpty() || everyone(deny));
    }

    private static void hosts(SmbConf conf, String section, List<Finding> out) {
        Setting deny = conf.last(section, "hostsdeny");
        if (deny == null || SmbConf.names(deny).isEmpty() || limitedHosts(conf, section)) return;
        List<String> allow = SmbConf.names(conf.effective(section, "hostsallow"));
        if (allow.isEmpty() || everyone(allow)) return;
        out.add(new Finding(deny.line(), Severity.MEDIUM, "hosts-open", "with both lists set, an address that is in neither "
                + "'hosts allow' nor 'hosts deny' gets in", "write 'hosts deny = ALL', or delete this line"));
    }

    private static boolean everyone(List<String> hosts) {
        return hosts.contains("all") || hosts.contains("0.0.0.0/0") || hosts.contains("0.0.0.0/0.0.0.0");
    }

    /** The last of "writable" / "read only" for this share, falling back to [global]. */
    private static Setting writableSource(SmbConf conf, String share) {
        Setting s = later(conf.last(share, "writable"), conf.last(share, "readonly"));
        return s != null ? s : later(conf.inherited(share, "writable"), conf.inherited(share, "readonly"));
    }

    private static Setting later(Setting a, Setting b) {
        if (a == null || b == null) return a == null ? b : a;
        return a.line() > b.line() ? a : b;
    }

    private static boolean isWritable(Setting s) {
        Boolean v = bool(s.value());
        if (v == null) return false; // invalid: reported as bad-value; Samba will not load it anyway
        return s.key().equals("writable") ? v : !v;
    }

    private static boolean isTrue(Setting s) {
        return s != null && Boolean.TRUE.equals(bool(s.value()));
    }

    private static boolean effectiveBool(SmbConf conf, String share, String key) {
        Setting s = conf.effective(share, key);
        Boolean v = s == null ? null : bool(s.value());
        return v != null ? v : BOOL_DEFAULTS.get(key);
    }

    static Boolean bool(String value) {
        String v = value.toLowerCase(Locale.ROOT);
        if (TRUE.contains(v)) return true;
        if (FALSE.contains(v)) return false;
        return null;
    }

    /** A one-word value the way Samba compares it: case and spaces do not count. */
    private static String word(Setting s) {
        return SmbConf.normalise(s.value());
    }
}
