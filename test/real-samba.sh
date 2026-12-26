#!/bin/bash
# Check sambalint's claims against the real Samba: testparm for "Samba cannot load the file",
# and a throwaway smbd on 127.0.0.1:4450 for who really gets in without a password.
# Needs testparm, smbd and smbclient. Does not need root and does not touch /etc/samba.
JAVA=${JAVA:-java} JAR=${JAR:-sambalint.jar}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
bad=0
fail() { echo "FAIL: $*"; bad=1; }
lint() { "$JAVA" -jar "$JAR" - < "$1"; }

# --- 1. files Samba cannot load, and files it can ---
loads() {
  printf "$1" > "$T/c.conf"
  ! testparm -s "$T/c.conf" 2>&1 | grep -q 'Error loading services'
}
while IFS= read -r c; do
  loads "$c" && fail "Samba loads this after all: $c"
  lint "$T/c.conf" | grep -q 'cannot load the file' || fail "sambalint missed: $c"
done <<'X'
[a]\npath = /tmp\nguest ok = no # note\n
[a]\npath = /tmp\nguest ok = "yes"\n
[a]\npath = /tmp\ncreate mask = rwx\n
[a\npath = /tmp\n
[a]\n= x\n
[global]\nntlm auth = on\n
[global]\nsecurity = share\n
[global]\nmap to guest = bad\n
[global]\nmin protocol = SMB1\n
X
while IFS= read -r c; do
  loads "$c" || fail "Samba cannot load this: $c"
  lint "$T/c.conf" | grep -q 'cannot load the file' && fail "sambalint wrongly says it cannot be loaded: $c"
done <<'X'
[a]\npath = /tmp\njust words\n
[a]\npath = /tmp\ncreate mask = 0777 # note\n
[a]\npath = /tmp\nvalid users = alice # note\n
[a]\npath = /tmp\nvalid_users = alice\n
[global]\nserver min protocol = CORE+\nntlm auth = 1\nmap to guest = BadUser\n
[globals]\nserver string = NAS #1\n
X
echo "loading checks done"

# --- 2. who gets in without a password ---
me=$(id -un)
mkdir -p "$T"/{lock,state,cache,pid,private,rpc,share}
chmod 700 "$T/private"; chmod 755 "$T"; chmod 777 "$T/share"; echo hello > "$T/share/file.txt"
{
  cat <<X
[global]
smb ports = 4450
interfaces = lo
bind interfaces only = yes
disable netbios = yes
load printers = no
lock directory = $T/lock
state directory = $T/state
cache directory = $T/cache
pid directory = $T/pid
private dir = $T/private
ncalrpc dir = $T/rpc
log file = $T/log
guest account = $me
X
  n=0
  while IFS= read -r c; do
    n=$((n + 1)); printf "[s$n]\npath = $T/share\n$c\n"
  done <<X
guest ok = no
guest ok = yes
guest ok = yes\nread only = no
guest only = yes\nwritable = yes
public = yes\nwriteable = yes\nvalid users = alice
public = yes\nwriteable = yes\nvalid users = alice, $me
public = yes\nwriteable = yes\ninvalid users = $me
guest ok = yes\nwrite list = $me
guest ok = yes\nwrite ok = yes\nread list = $me
guest ok = yes\nwritable = yes\nread only = yes
guest ok = yes\nwritable = yes\navailable = no
guest_ok = yes\nwritable = yes
X
  printf '[global]\nguest ok = yes\n[late]\npath = %s/share\n' "$T"
} > "$T/smb.conf"

# smbd starts its own session and stops everything in it when it ends, so keep it apart from this shell.
setsid bash -c 'smbd -F -s "$1"; true' - "$T/smb.conf" > "$T/smbd.out" 2>&1 &
trap 'kill "$(cat "$T/pid/smbd.pid")"; sleep 0.3; rm -rf "$T"' EXIT
client() { timeout 10 smbclient "//127.0.0.1/$1" -N -p 4450 -s /dev/null -c "$2" 2>&1; }
for _ in $(seq 50); do client s2 ls | grep -q file.txt && break; sleep 0.1; done

lint "$T/smb.conf" > "$T/lint.txt"
for s in $(sed -n 's/^\[\(s[0-9]*\|late\)\]$/\1/p' "$T/smb.conf"); do
  real=none
  client "$s" "ls file.txt" | grep -q 'file.txt  ' && real=read
  client "$s" "put $T/smb.conf up-$s.txt" | grep -q '^putting' && real=write
  said=none
  grep -F "[$s]" "$T/lint.txt" | grep -q 'guest-read' && said=read
  grep -F "[$s]" "$T/lint.txt" | grep -q 'guest-write' && said=write
  echo "$s: smbd $real, sambalint $said"
  [ "$real" = "$said" ] || fail "$s differs"
done
[ "$bad" -eq 0 ] || { tail -5 "$T/smbd.out"; exit 1; }
echo "sambalint and Samba $(smbd -V | cut -d' ' -f2) agree"
