# sambalint

[![tests](https://github.com/subnetsmith/sambalint/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/sambalint/actions/workflows/ci.yml)

Finds the lines in your Samba `smb.conf` that let strangers in, turn old weak logins back on, or stop Samba loading the file.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/demo-dark.svg">
  <img alt="Terminal: sambalint on sample/smb.conf, with its real output: SMB1 and NTLMv1 turned on, mistyped passwords let in as guest, a share anyone can write to, a create mask of 0777, a comment that stops Samba loading the file, links that lead out of a share and /etc being shared, each with the fix" src="docs/demo-light.svg">
</picture>

Every finding ends with the fix: the line to write instead, or what to change.

## Install

```
curl -LO https://github.com/subnetsmith/sambalint/releases/latest/download/sambalint.jar
```

It needs Java 17 or newer and nothing else.

## Use

On the server. With nothing after it, it looks for `/etc/samba/smb.conf`, then the FreeBSD, source-build and OpenWrt places, then `smb.conf` in the current folder. It changes nothing:

```
java -jar sambalint.jar
```

No Java on the server? Copy the file and check the copy:

```
scp user@server:/etc/samba/smb.conf .
java -jar sambalint.jar smb.conf
```

This sample is set up well:

```
$ java -jar sambalint.jar sample/good.conf
read sample/good.conf
0 finding(s): 0 high, 0 medium, 0 low
```

`-` reads from a pipe. Use it with `testparm -s` if your config has `include` or `copy` lines, because Samba then puts it all together first:

```
testparm -s | java -jar sambalint.jar -
```

`--json` prints the same for scripts. Exit code is 0 when nothing is found, 1 when something is, 2 on an error. Colour is used only on a terminal, and never when `NO_COLOR` is set.

## What it checks

| Rule | Why it matters |
|------|----------------|
| `guest-write` | A share anyone can change without a password. Medium when `hosts allow` limits who can connect. `guest-read` is the read-only version (low). |
| `hosts-open` | With `hosts allow` and a `hosts deny` that is not `ALL`, an address in neither list gets in. |
| `root` | `force user = root`, `admin users` or `guest account = root`: files are handled as root, whatever their permissions say. |
| `smb1` | `min protocol = NT1` (or older) turns SMB1 back on. |
| `ntlmv1`, `lanman` | Old logins that can be cracked back to the password. |
| `null-passwords`, `plaintext` | Empty passwords allowed, or `encrypt passwords = no`. |
| `map-to-guest` | `bad password` turns a mistyped password into a guest login. |
| `system-path` | A share of `/`, `/etc`, `/root`, `/usr` and other system folders. |
| `wide-links` | Links that lead out of the share. Low when Samba ignores the setting. |
| `world-writable` | A `create mask` or `directory mask` that gives every account on the server write access. |
| `inline-comment` | `guest ok = no # note` is not a comment, and Samba cannot load the file. In `valid users` every word of the comment counts as a user. |
| `bad-value`, `syntax` | `ntlm auth = on`, `security = share`, a missing `]`: Samba cannot load the file. |
| `typo-name` | `valid_users` with an underscore is ignored, so the share is open to every user. |
| `duplicate` | The same option set twice with different values. |

## Why it's useful

`testparm` tells you if the file loads, not if it is safe.
A share copied from an old guide often has SMB1, guest write access or `force user = root` in it, and nothing warns you.

## How it works

- It reads the file like Samba's own parser: comments only at the start of a line, `\` joins lines, and names ignore case and spaces. Other spellings count too (`public` is `guest ok`, `writeable` is `writable`).
- Share options in `[global]` are the default for the shares below it. Shares above it do not get them, as in Samba.
- To decide if a guest gets in, it looks at `guest ok`, `guest only`, `valid users`, `invalid users`, `read list`, `write list` and `hosts allow` together. So `guest ok = yes` with `valid users = alice` is not reported: Samba turns the guest away.
- `test/real-samba.sh` checks this on every push. It starts a real Samba server on the test machine, tries each share without a password, and compares what happened with what sambalint said.

## Limits

- It reads one file. `include`, `copy` and registry settings are not followed; it prints a note when it sees them.
- It does not look at file permissions on disk. A guest can only change what the guest account may change there.
- Groups such as `valid users = @family` are not looked up. If the guest account is in that group, guests get in and it will not say so.
- It does not know every Samba option. `testparm` lists names Samba does not know.
- Print shares and shares with `available = no` are skipped.

Build from source with `sh build.sh` (runs the tests, then makes `sambalint.jar`).
