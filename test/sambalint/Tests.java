package sambalint;

import java.util.List;
import java.util.stream.Collectors;

import sambalint.Rules.Finding;

/** Plain-assert tests, run with "java -ea" so no test library is needed. */
public final class Tests {

    public static void main(String[] args) {
        if (!Tests.class.desiredAssertionStatus()) throw new AssertionError("run with java -ea");
        parsesLikeSamba();
        cleanConfigHasNoFindings();
        globalWeaknesses();
        guestWriteUsesGlobalDefaultsAndLastLine();
        inlineCommentKeepsDefault();
        systemPathsAndMasks();
        wideLinksOnlyHighWhenActive();
        printersAreSkipped();
        badInputDoesNotCrash();
        System.out.println("all tests passed");
    }

    static List<String> rules(String text) {
        return Rules.check(SmbConf.parse(text)).stream().map(Finding::rule).collect(Collectors.toList());
    }

    static void parsesLikeSamba() {
        SmbConf c = SmbConf.parse("workgroup = HOME\n# c\n; c\n[ Media ]\n  Guest  OK = yes\nwriteable = \\\n  yes\n");
        assert c.problems.isEmpty() : c.problems;
        assert c.settings.size() == 3 : c.settings;
        assert c.settings.get(0).section().equals("global"); // before any section
        SmbConf.Setting g = c.settings.get(1);
        assert g.section().equals("media") && g.key().equals("guestok") && g.line() == 5 : g;
        SmbConf.Setting w = c.settings.get(2);
        assert w.key().equals("writable") && w.value().equals("yes") && w.line() == 6 : w;
    }

    static void cleanConfigHasNoFindings() {
        String conf = """
                [global]
                   workgroup = WORKGROUP
                   server min protocol = SMB2_10
                   map to guest = bad user
                [media]
                   path = /srv/media
                   read only = no
                   valid users = alice
                   create mask = 0664
                """;
        assert rules(conf).isEmpty() : rules(conf);
    }

    static void globalWeaknesses() {
        List<String> r = rules("""
                [global]
                min protocol = NT1
                ntlm auth = yes
                lanman auth = yes
                null passwords = yes
                encrypt passwords = no
                map to guest = Bad Password
                security = share
                server signing = disabled
                """);
        assert r.equals(List.of("smb1", "ntlmv1", "lanman", "null-passwords", "plaintext",
                "map-to-guest", "security", "signing-off")) : r;
        assert rules("[global]\nntlm auth = ntlmv2-only\n").isEmpty();
        assert rules("[global]\nntlm auth = maybe\n").equals(List.of("bad-value"));
    }

    static void guestWriteUsesGlobalDefaultsAndLastLine() {
        // guest ok in [global] is the default for every share.
        assert rules("[global]\nguest ok = yes\n[pub]\npath = /srv/pub\nwritable = yes\n").equals(List.of("guest-write"));
        assert rules("[pub]\npath = /srv/pub\npublic = yes\n").equals(List.of("guest-read"));
        // The later of "read only" and "writable" wins.
        assert rules("[pub]\npath = /srv/pub\nguest ok = yes\nwritable = yes\nread only = yes\n")
                .equals(List.of("guest-read"));
        assert rules("[pub]\npath = /srv/pub\nguest only = yes\nread only = no\n").equals(List.of("guest-write"));
    }

    static void inlineCommentKeepsDefault() {
        // "yes # temp" is not a yes/no: Samba rejects the file, so no guest finding on top.
        List<Finding> f = Rules.check(SmbConf.parse("[a]\npath = /srv/a\nguest ok = yes # temp\n"));
        assert f.size() == 1 && f.get(0).rule().equals("inline-comment") && f.get(0).line() == 3 : f;
        assert f.get(0).message().contains("rejects the whole file");
        assert rules("[a]\npath = /srv/a\nread only = nope\n").equals(List.of("bad-value"));
    }

    static void systemPathsAndMasks() {
        assert rules("[root]\npath = /\n").equals(List.of("system-path"));
        List<Finding> f = Rules.check(SmbConf.parse("[cfg]\npath = /etc/\nwritable = yes\n"));
        assert f.size() == 1 && f.get(0).severity() == Rules.Severity.HIGH : f;
        assert rules("[x]\npath = /var/lib/x\n").equals(List.of("system-path"));
        assert rules("[x]\npath = /srv/etc\n").isEmpty(); // only real system dirs
        assert rules("[homes]\npath = /home/%S\n").isEmpty();
        assert rules("[x]\npath = /srv/x\ncreate mask = 0777\n").equals(List.of("world-writable"));
        assert rules("[x]\npath = /srv/x\nforce directory mode = 0775\n").isEmpty();
        assert rules("[x]\npath = /srv/x\ndirectory mask = rwx\n").equals(List.of("bad-value"));
    }

    static void wideLinksOnlyHighWhenActive() {
        List<Finding> off = Rules.check(SmbConf.parse("[x]\npath = /srv/x\nwide links = yes\n"));
        assert off.size() == 1 && off.get(0).severity() == Rules.Severity.LOW : off;
        List<Finding> on = Rules.check(SmbConf.parse(
                "[global]\nallow insecure wide links = yes\n[x]\npath = /srv/x\nwide links = yes\n"));
        assert on.size() == 1 && on.get(0).severity() == Rules.Severity.HIGH : on;
        List<Finding> smb1ext = Rules.check(SmbConf.parse(
                "[global]\nsmb1 unix extensions = no\n[x]\npath = /srv/x\nwide links = yes\n"));
        assert smb1ext.get(0).severity() == Rules.Severity.HIGH : smb1ext;
    }

    static void printersAreSkipped() {
        assert rules("[printers]\npath = /var/spool/samba\nprintable = yes\nguest ok = yes\n").isEmpty();
    }

    static void badInputDoesNotCrash() {
        assert rules("").isEmpty();
        assert rules("[broken\njust words\n= novalue\n").equals(List.of("syntax", "syntax", "syntax"));
        assert rules("[x]\npath = /srv/x\nwritable = \\").equals(List.of("bad-value")); // backslash on the last line, nothing to join
        assert Main.run(new String[0]) == 2;
        assert Main.run(new String[] {"no/such/file.conf"}) == 2;
    }
}
