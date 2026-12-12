# sambalint

[![tests](https://github.com/subnetsmith/sambalint/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/sambalint/actions/workflows/ci.yml)

Reads your Samba `smb.conf` and flags settings that let strangers in, turn on SMB1 or open more of the server than you meant to share.

```
$ printf '[share]\npath = /srv/share\npublic = yes\nwriteable = yes\n' | java -jar sambalint.jar -
    3  HIGH    guest-write     [share] lets anyone on the network write, change and delete files without a password

1 findings: 1 high, 0 medium, 0 low
```

## Install

```
curl -LO https://github.com/subnetsmith/sambalint/releases/latest/download/sambalint.jar
```

Run it with `java -jar sambalint.jar` (Java 17 or newer). No other dependencies.

## Use

Check a config. The sample is in `sample/smb.conf` and uses made-up shares and users.

```
$ java -jar sambalint.jar smb.conf
    4  HIGH    smb1            'NT1' turns SMB1 back on: no pre-auth integrity and a history of remote-code bugs (EternalBlue). The default is SMB2_02
    5  HIGH    ntlmv1          NTLMv1 logins are allowed; their responses can be cracked back to the password hash. Use 'ntlm auth = ntlmv2-only'
    6  MEDIUM  map-to-guest    a user who mistypes their password is let in as guest without being told; 'bad user' is the usual choice
   11  HIGH    guest-write     [media] lets anyone on the network write, change and delete files without a password
   13  MEDIUM  world-writable  'create mask = 0777' lets new files be written by every account on the server; drop the last digit to 4 or 5
   18  MEDIUM  inline-comment  smb.conf has no comments after a value; it is not a valid yes/no, so Samba rejects the whole file ('Error loading services'). Put the comment on its own line
   20  HIGH    wide-links      [backup] follows symlinks out of the share, so a user who can make a link can read any file smbd can
   23  MEDIUM  system-path     [config] shares /etc, part of the operating system

8 findings: 4 high, 4 medium, 0 low
```

The first column is the line number. Exit code 1 means something was found. A clean file gives exit code 0:

```
$ java -jar sambalint.jar good.conf

0 findings: 0 high, 0 medium, 0 low
```

Read from a pipe with `-`, for example the merged config Samba itself sees:

```
testparm -s 2>/dev/null | java -jar sambalint.jar -
```

## What it checks

| Rule | Why it matters |
|------|----------------|
| `smb1` | `min protocol = NT1` (or older) turns SMB1 back on. |
| `ntlmv1`, `lanman` | Old login methods whose responses crack back to the password. |
| `null-passwords`, `plaintext` | Empty passwords allowed, or passwords sent in clear. |
| `guest-write` | A share anyone can write to with no password. `guest-read` is the read-only version (low). |
| `map-to-guest` | `bad password` quietly turns a mistyped password into a guest login. |
| `system-path` | A share of `/`, `/etc`, `/var` and other system folders. |
| `wide-links` | Symlinks that lead out of the share. High only when Samba really follows them. |
| `world-writable` | A `create mask` or `directory mask` that gives every local account write access. |
| `inline-comment` | `guest ok = no # note` is not a comment in Samba. The value becomes invalid and Samba rejects the whole file. On a path or user list the comment quietly becomes part of the value. |
| `signing-off`, `security` | Signing turned off, or `security = share` from an old guide (removed in Samba 4.0). |
| `bad-value`, `duplicate`, `syntax` | Values Samba ignores, keys set twice, lines it skips. |

## Why it's useful

`testparm` tells you if the file parses, not if it is safe. A home NAS share copied from an old guide often has SMB1, guest write access or a comment that silently changes a value.
This finds those in a second, with the line number and the reason.

## How it works

- It reads the file like Samba's parser: `[sections]`, `name = value` split on the first `=`, `#` and `;` only at the start of a line, and `\` to continue a line. Names ignore case and spaces, so `Guest OK` and `guestok` are the same.
- Synonyms are folded into one name (`public` is `guest ok`, `writeable` and `write ok` are `writable`, `min protocol` is `server min protocol`).
- Share options set in `[global]` are the default for every share, so a share is checked with its own value first, then the global one, then Samba's documented default.
- For write access the later of `read only` and `writable` wins, as in Samba. A yes/no value Samba cannot read is reported as `bad-value` and not counted as "yes".
- `wide links` is only high when `unix extensions` is off or `allow insecure wide links` is on, because otherwise Samba ignores it.

## Limits

- It does not follow `include =` lines. Pipe in `testparm -s` to check the merged config.
- It does not check `valid users`, `hosts allow` or file permissions on disk.
- It does not know every Samba option, so it does not report unknown names. `testparm` does that.
- Print shares (`printable = yes`) are skipped.

Only use on systems you own or have permission to check.

Build from source with `sh build.sh` (runs the tests, then makes `sambalint.jar`).
