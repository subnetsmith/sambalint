package sambalint;

import java.util.List;

import sambalint.Rules.Finding;
import sambalint.Rules.Severity;

/** Plain-assert tests, run with "java -ea" so no test library is needed. */
public final class Tests {

    public static void main(String[] args) {
        if (!Tests.class.desiredAssertionStatus()) throw new AssertionError("run with java -ea");
        parsesLikeSamba();
        cleanConfigsHaveNoFindings();
        globalWeaknesses();
        valuesSambaRefuses();
        guestWriteUsesGlobalDefaultsAndLastLine();
        guestsKeptOut();
        hostLists();
        rootRights();
        inlineComments();
        misspelledNames();
        systemPathsAndMasks();
        wideLinksFollowSamba();
        closedSharesAreSkipped();
        badInputDoesNotCrash();
        output();
        System.out.println("all tests passed");
    }

    static List<Finding> check(String text) {
        return Rules.check(SmbConf.parse(text));
    }

    static List<String> rules(String text) {
        return check(text).stream().map(Finding::rule).toList();
    }

    /** The severity of the only finding. */
    static Severity one(String rule, String text) {
        List<Finding> f = check(text);
        assert f.size() == 1 && f.get(0).rule().equals(rule) : f;
        assert !f.get(0).fix().isEmpty();
        return f.get(0).severity();
    }

    static void parsesLikeSamba() {
        SmbConf c = SmbConf.parse("workgroup = HOME\n# c\n; c\n[ My Media ]\n  Guest  OK = yes\nwriteable = \\\n  yes\n");
        assert c.problems.isEmpty() : c.problems;
        assert c.settings.size() == 3 : c.settings;
        assert c.settings.get(0).section().equals("global"); // before any section
        SmbConf.Setting g = c.settings.get(1);
        assert g.section().equals("mymedia") && g.key().equals("guestok") && g.line() == 5 : g;
        assert c.shares.get("mymedia").title().equals("My Media");
        SmbConf.Setting w = c.settings.get(2);
        assert w.key().equals("writable") && w.value().equals("yes") && w.line() == 6 : w;

        // A comment ending in a backslash does not hide the next line.
        assert SmbConf.parse("[a]\n# note \\\nguest ok = yes\n").settings.size() == 1;
        // Joined lines keep the space between them.
        SmbConf.Setting v = SmbConf.parse("[a]\nvalid users = alice\\\n   \"Domain Users\"; bob\n").settings.get(0);
        assert SmbConf.names(v).equals(List.of("alice", "domain users", "bob")) : v;
        assert SmbConf.parse("[globals]\nguest ok = yes\n").settings.get(0).section().equals("global");
    }

    static void cleanConfigsHaveNoFindings() {
        String conf = """
                [global]
                   workgroup = WORKGROUP
                   server string = NAS #1
                   server min protocol = SMB2_10
                   server signing = disabled
                   map to guest = bad user
                [media]
                   path = /srv/media
                   read only = no
                   valid users = alice
                   create mask = 0664
                """;
        assert rules(conf).isEmpty() : rules(conf);
        // The active lines of the smb.conf Ubuntu installs.
        String ubuntu = """
                [global]
                   workgroup = WORKGROUP
                   server string = %h server (Samba, Ubuntu)
                   log file = /var/log/samba/log.%m
                   max log size = 1000
                   logging = file
                   panic action = /usr/share/samba/panic-action %d
                   server role = standalone server
                   obey pam restrictions = yes
                   unix password sync = yes
                   passwd program = /usr/bin/passwd %u
                   passwd chat = *Enter\\snew\\s*\\spassword:* %n\\n *password\\supdated\\ssuccessfully* .
                   pam password change = yes
                   map to guest = bad user
                   usershare allow guests = yes
                [printers]
                   comment = All Printers
                   browseable = no
                   path = /var/tmp
                   printable = yes
                   guest ok = no
                   read only = yes
                   create mask = 0700
                [print$]
                   comment = Printer Drivers
                   path = /var/lib/samba/printers
                   browseable = yes
                   read only = yes
                   guest ok = no
                """;
        assert rules(ubuntu).isEmpty() : rules(ubuntu);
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
                guest account = root
                """);
        assert r.equals(List.of("smb1", "ntlmv1", "lanman", "null-passwords", "plaintext",
                "map-to-guest", "root")) : r;
        assert one("smb1", "[global]\nserver min protocol = CORE+\n") == Severity.HIGH;
        assert one("smb1", "[global]\nprotocol = NT1\n") == Severity.HIGH;
        // lanman auth does nothing without NTLMv1, and only SMB1 asks for plain-text passwords.
        assert one("lanman", "[global]\nlanman auth = yes\n") == Severity.LOW;
        assert one("plaintext", "[global]\nencrypt passwords = no\n") == Severity.MEDIUM;
        assert rules("[global]\nntlm auth = ntlmv2-only\n").isEmpty();
    }

    static void valuesSambaRefuses() {
        assert one("bad-value", "[global]\nntlm auth = on\n") == Severity.MEDIUM; // yes and no work, on and off do not
        assert one("bad-value", "[global]\nsecurity = share\n") == Severity.MEDIUM;
        assert one("bad-value", "[global]\nmin protocol = SMB1\n") == Severity.MEDIUM;
        assert one("bad-value", "[global]\nmap to guest = bad\n") == Severity.MEDIUM;
        assert one("bad-value", "[a]\npath = /srv/a\nread only = nope\n") == Severity.MEDIUM;
        assert one("bad-value", "[a]\npath = /srv/a\ndirectory mask = rwx\n") == Severity.MEDIUM;
    }

    static void guestWriteUsesGlobalDefaultsAndLastLine() {
        // guest ok in [global] is the default for every share.
        assert rules("[global]\nguest ok = yes\n[pub]\npath = /srv/pub\nwritable = yes\n").equals(List.of("guest-write"));
        // ...but only for shares below it: Samba copies the defaults when it reaches the share.
        assert rules("[pub]\npath = /srv/pub\nwritable = yes\n[global]\nguest ok = yes\n").isEmpty();
        assert rules("[pub]\npath = /srv/pub\npublic = yes\n").equals(List.of("guest-read"));
        // The later of "read only" and "writable" wins.
        assert rules("[pub]\npath = /srv/pub\nguest ok = yes\nwritable = yes\nread only = yes\n")
                .equals(List.of("guest-read"));
        // The man page says "guest only" needs "guest ok", but smbd lets guests in without it.
        assert rules("[pub]\npath = /srv/pub\nguest only = yes\nread only = no\n").equals(List.of("guest-write"));
        // The user lists apply to the guest account.
        assert rules("[pub]\npath = /srv/pub\nguest ok = yes\nwrite list = nobody\n").equals(List.of("guest-write"));
        assert rules("[pub]\npath = /srv/pub\nguest ok = yes\nwrite list = alice\n").equals(List.of("guest-read"));
    }

    static void guestsKeptOut() {
        String pub = "[pub]\npath = /srv/pub\nguest ok = yes\nwritable = yes\n";
        assert rules(pub + "valid users = alice\n").isEmpty();
        assert rules(pub + "invalid users = root nobody\n").isEmpty();
        assert rules(pub + "valid users = alice, nobody\n").equals(List.of("guest-write"));
        assert rules("[global]\nguest account = ftp\n" + pub + "valid users = ftp\n").equals(List.of("guest-write"));
    }

    static void hostLists() {
        String pub = "[pub]\npath = /srv/pub\nguest ok = yes\nwritable = yes\n";
        assert one("guest-write", pub) == Severity.HIGH;
        assert one("guest-write", pub + "hosts allow = 192.168.1.\n") == Severity.MEDIUM;
        assert one("guest-write", "[global]\nallow hosts = 192.168.1.\ndeny hosts = ALL\n" + pub) == Severity.MEDIUM;
        assert one("guest-write", pub + "hosts allow = ALL\n") == Severity.HIGH;
        // A deny list that is not ALL lets in every address on neither list.
        assert rules(pub + "hosts allow = 192.168.1.\nhosts deny = 10.9.9.9\n").equals(List.of("guest-write", "hosts-open"));
        assert rules("[global]\nhosts deny = 10.9.9.9\n").isEmpty();
    }

    static void rootRights() {
        assert one("root", "[a]\npath = /srv/a\nforce user = root\n") == Severity.MEDIUM;
        assert one("root", "[a]\npath = /srv/a\nforce user = root\nwritable = yes\n") == Severity.HIGH;
        assert one("root", "[a]\npath = /srv/a\nadmin users = alice\n") == Severity.MEDIUM;
        assert rules("[a]\npath = /srv/a\nforce user = media\nwritable = yes\n").isEmpty();
    }

    static void inlineComments() {
        // "yes # temp" is not a yes/no: Samba rejects the file, so no guest finding on top.
        List<Finding> f = check("[a]\npath = /srv/a\nguest ok = yes # temp\n");
        assert f.size() == 1 && f.get(0).rule().equals("inline-comment") && f.get(0).line() == 3 : f;
        assert f.get(0).fix().startsWith("write 'guest ok = yes'") : f;
        assert one("inline-comment", "[a]\npath = /srv/a\nvalid users = alice # not bob\n") == Severity.MEDIUM;
        assert one("inline-comment", "[a]\npath = /srv/a # films\n") == Severity.MEDIUM;
        assert rules("[a]\npath = /srv/disk #2\ncomment = Films # and series\n").isEmpty();
        assert rules("[a]\npath = /srv/a\ncreate mask = 0644 # note\n").isEmpty(); // Samba stops at the space
    }

    static void misspelledNames() {
        List<Finding> f = check("[a]\npath = /srv/a\nvalid_users = alice\n");
        assert f.size() == 1 && f.get(0).fix().equals("write 'valid users = alice'") : f;
        assert rules("[a]\npath = /srv/a\nvfs objects = full_audit\nfull_audit:prefix = x\n").isEmpty();
    }

    static void systemPathsAndMasks() {
        assert one("system-path", "[root]\npath = /\n") == Severity.MEDIUM;
        assert one("system-path", "[cfg]\npath = \"/etc/\"\nwritable = yes\n") == Severity.HIGH;
        for (String p : List.of("/var", "/var/lib/", "/usr/bin", "//root", "/var/lib/samba/private", "/var/log/samba")) {
            assert rules("[x]\npath = " + p + "\n").equals(List.of("system-path")) : p;
        }
        for (String p : List.of("/srv/etc", "/etcetera", "/var/www/html", "/var/lib/samba/sysvol", "/usr/local/media", "/home/%S")) {
            assert rules("[x]\npath = " + p + "\n").isEmpty() : p;
        }
        assert one("world-writable", "[x]\npath = /srv/x\ncreate mask = 0777\n") == Severity.MEDIUM;
        assert check("[x]\ncreate mask = 0777\n").get(0).fix().equals("write 'create mask = 0775'");
        assert rules("[x]\npath = /srv/x\nforce directory mode = 0775\n").isEmpty();
    }

    static void wideLinksFollowSamba() {
        String share = "[x]\npath = /srv/x\nwide links = yes\n";
        assert one("wide-links", share) == Severity.LOW; // Samba ignores it here
        assert one("wide-links", "[global]\nallow insecure wide links = yes\n" + share) == Severity.MEDIUM;
        // With SMB1 on as well, clients can create the links themselves.
        List<Finding> f = check("[global]\nmin protocol = NT1\nallow insecure wide links = yes\n" + share);
        assert f.size() == 2 && f.get(1).rule().equals("wide-links") && f.get(1).severity() == Severity.HIGH : f;
        assert one("wide-links", "[global]\nsmb1 unix extensions = no\n" + share) == Severity.MEDIUM;
    }

    static void closedSharesAreSkipped() {
        assert rules("[printers]\npath = /var/spool/samba\nprintable = yes\nguest ok = yes\n").isEmpty();
        assert rules("[old]\npath = /etc\navailable = no\nguest ok = yes\n").isEmpty();
    }

    static void badInputDoesNotCrash() {
        assert rules("").isEmpty();
        assert rules("[broken\njust words\n= novalue\n").equals(List.of("syntax", "syntax", "syntax"));
        assert rules("[x]\npath = /srv/x\nwritable = \\").equals(List.of("bad-value")); // backslash on the last line
        assert rules("[x]\npath =\ncreate mask = 99999999999999999999\nvalid users = \"\n").equals(List.of("bad-value"));
        assert Main.run(new String[] {"no/such/file.conf"}) == 2;
        assert Main.run(new String[] {"--nope"}) == 2;
        assert Main.run(new String[] {"a", "b"}) == 2;
    }

    static void output() {
        SmbConf c = SmbConf.parse("[a\u001b[31m]\npath = /srv/a\nguest ok = yes\ninclude = /etc/samba/more.conf\n");
        String text = Main.text("x", Rules.check(c), Rules.notes(c), false);
        assert !text.contains("\u001b") : "control codes from the file must not reach the terminal";
        assert text.contains("note: line 4:") && text.contains("1 finding(s): 0 high, 0 medium, 1 low") : text;
        assert Main.text("x", Rules.check(c), List.of(), true).contains("\u001b[1;34mLOW");
        String json = Main.json("a\"b", Rules.check(c), Rules.notes(c));
        assert json.startsWith("{\"file\":\"a\\\"b\",\"findings\":[{\"line\":3,\"severity\":\"low\"") : json;
    }
}
