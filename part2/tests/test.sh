#!/bin/sh
# Part 2 public tests (filelocker).
#
#   make test            (or: sudo ./tests/test.sh)
#
# Optional overrides: PAYLOAD=... PASS=... sudo -E ./tests/test.sh
#
# The tests run the reader/echo programs as two unprivileged UIDs:
#   UID A / B = 1001 / 1002 when those users exist, otherwise the user who
#   ran sudo (or `student`) / nobody (65534).
# Do not run other programs as these UIDs while the tests run: an `echo` of
# the passphrase elsewhere would unlock the file early.

cd "$(dirname "$0")/.." || exit 1

LOG=test-logs
TOTAL=18

pass=0
fail=0
T=0

ok()  { T=$((T + 1)); printf '%-60s PASS  %s\n' "[$T/$TOTAL] $1" "$2"; pass=$((pass + 1)); }
bad() {
	T=$((T + 1)); printf '%-60s FAIL\n' "[$T/$TOTAL] $1"; shift
	for l in "$@"; do printf '%s\n' "$l"; done | sed 's/^/      /'
	fail=$((fail + 1))
}

if [ "$(id -u)" != 0 ]; then
	echo "please run as root: sudo ./tests/test.sh"
	exit 1
fi
if ! command -v setpriv > /dev/null 2>&1; then
	echo "setpriv (util-linux) is required"
	exit 1
fi
if [ ! -x ./filelocker ] || [ ! -x ./tests/fltest ]; then
	echo "build first: make"
	exit 1
fi

# ---- parameters -------------------------------------------------------------
# Prefer the dedicated test users 1001/1002 of the guest image; otherwise fall
# back to the sudo user (or student) and nobody.
if getent passwd 1001 > /dev/null && getent passwd 1002 > /dev/null; then
	UID_A=1001
	UID_B=1002
else
	UID_A=${SUDO_UID:-}
	if [ -z "$UID_A" ] || [ "$UID_A" = 0 ]; then
		UID_A=$(id -u student 2> /dev/null || echo 1000)
	fi
	UID_B=65534
	[ "$UID_A" = "$UID_B" ] && UID_B=65533
fi

rnd() { od -An -N4 -tx4 /dev/urandom | tr -d ' \n'; }
R=$(rnd)
PAYLOAD=${PAYLOAD:-"LOCKED by fltest $R"}
PASS=${PASS:-"pw_$(rnd)"}

WORK=$(mktemp -d /tmp/fl.XXXXXX) || exit 1
chmod 755 "$WORK"
LOCKED=$WORK/secret.txt
CONTENT="top secret $R: the quick brown fox jumps over the lazy dog"

# Inputs must satisfy SPEC 2.3: filename 1..49, payload 1..127,
# passphrase 1..62, payload < file size <= 128.
die_param() { echo "bad parameters: $1"; rm -rf "$WORK"; exit 1; }
PLEN=$(printf '%s' "$PAYLOAD" | wc -c)
PWLEN=$(printf '%s' "$PASS" | wc -c)
FLEN=$(printf '%s' "$LOCKED" | wc -c)
[ "$PLEN" -ge 1 ] && [ "$PLEN" -le 127 ] || die_param "payload length $PLEN not in 1..127"
[ "$PWLEN" -ge 1 ] && [ "$PWLEN" -le 62 ] || die_param "passphrase length $PWLEN not in 1..62"
[ "$FLEN" -le 49 ] || die_param "locked filename length $FLEN > 49"
case $PASS in
*[!A-Za-z0-9_.-]*) die_param "passphrase may only use A-Z a-z 0-9 _ . -" ;;
esac
# Make the file at least 16 bytes longer than the payload (capped at 128).
SIZE=$(printf '%s' "$CONTENT" | wc -c)
WANT=$((PLEN + 16))
[ "$WANT" -gt 128 ] && WANT=128
if [ "$SIZE" -lt "$WANT" ]; then
	CONTENT="$CONTENT$(head -c $((WANT - SIZE)) /dev/zero | tr '\0' '.')"
	SIZE=$WANT
fi
[ "$PLEN" -lt "$SIZE" ] || die_param "payload ($PLEN) must be shorter than the file ($SIZE)"

LOADER=
cleanup() {
	if [ -n "$LOADER" ] && kill -0 "$LOADER" 2> /dev/null; then
		kill -INT "$LOADER" 2> /dev/null
		wait "$LOADER" 2> /dev/null
	fi
	rm -rf "$WORK"
	# let the student delete the logs without sudo
	[ -n "$SUDO_UID" ] && chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$LOG" 2> /dev/null
}
trap cleanup EXIT
trap 'exit 1' INT TERM

rm -rf "$LOG"
mkdir -p "$LOG"

# Files. All contents are written without a trailing newline.
mkfile() { printf '%s' "$2" > "$1"; chmod 644 "$1"; }
mkfile "$LOCKED" "$CONTENT"
O1=$WORK/notes.txt;      C1="other file one $R"
O2=$WORK/data.csv;       C2="other,file,two,$R"
P1=$LOCKED.bak;          CP1="prefix file bak $R"
P2=${LOCKED}2;           CP2="prefix file two $R"
P3=${LOCKED%?};          CP3="shorter name $R"
mkfile "$O1" "$C1"; mkfile "$O2" "$C2"
mkfile "$P1" "$CP1"; mkfile "$P2" "$CP2"; mkfile "$P3" "$CP3"

cp ./tests/fltest "$WORK/fltest"
chmod 755 "$WORK/fltest"
FLTEST=$WORK/fltest

# What a masked read of the whole file must return: payload + NUL padding.
{ printf '%s' "$PAYLOAD"; head -c $((SIZE - PLEN)) /dev/zero; } > "$LOG/expected_masked"
printf '%s' "$CONTENT" > "$LOG/expected_real"

cat > "$LOG/params" << EOF
locked file : $LOCKED ($SIZE bytes)
payload     : $PAYLOAD ($PLEN bytes)
passphrase  : $PASS
UID A / B   : $UID_A / $UID_B
EOF

# ---- helpers ----------------------------------------------------------------
# as_uid <uid> <cmd...>: run cmd as an unprivileged UID, from $WORK
as_uid() {
	u=$1; shift
	(cd "$WORK" && setpriv --reuid="$u" --regid="$u" --clear-groups "$@")
}

# fl <name> <uid> <fltest args...>: run fltest, log to $LOG/<name>.log, set FLPID
fl() {
	name=$1; u=$2; shift 2
	as_uid "$u" "$FLTEST" "$@" > "$LOG/$name.log" 2>&1
	st=$?
	FLPID=$(sed -n 's/^pid \([0-9]*\)$/\1/p' "$LOG/$name.log")
	return $st
}
# needs_mask <label>: a "not masked" check proves nothing while masking itself
# is broken, so fail it instead of letting a no-op program pass.
MASK_OK=
needs_mask() {
	[ -n "$MASK_OK" ] && return 0
	bad "$1" "not checked: masking does not work yet (see the 'cat <locked>' test)"
	return 1
}
fails_of() { grep '^FAIL' "$LOG/$1.log" | sed 's/^FAIL //'; }

# wait_log <ERE> [tenths of a second]: wait until loader.log matches
wait_log() {
	n=0
	while [ $n -lt "${2:-30}" ]; do
		grep -Eq "$1" "$LOG/loader.log" && return 0
		sleep 0.1
		n=$((n + 1))
	done
	return 1
}
# no_log <ERE>: give the loader time to print, then require no match
no_log() { sleep 0.5; ! grep -Eq "$1" "$LOG/loader.log"; }

show() { od -c "$1" 2> /dev/null | head -4; }

# cat_check <uid> <outname> <expected file>
cat_check() {
	as_uid "$1" cat "$LOCKED" > "$LOG/$2" 2>&1
	cmp -s "$LOG/$2" "$3"
}

block_re() { echo "\\[block\\] masked read by pid $1 \\(uid $2, comm $3\\)"; }
unlock_re() { echo "\\[unlock\\] UID $1 whitelisted \\(pid [0-9]+, comm $2\\)"; }

echo "== Part 2 public tests =="

# sanity: the file is readable before the lock
if ! as_uid "$UID_A" cat "$LOCKED" | cmp -s - "$LOG/expected_real"; then
	echo "setup error: UID $UID_A cannot read $LOCKED before loading filelocker"
	exit 1
fi

# ---- [1] load and attach ------------------------------------------------------
./filelocker -f "$LOCKED" -t "$PAYLOAD" -p "$PASS" > "$LOG/loader.log" 2>&1 &
LOADER=$!
if ! wait_log '^filelocker active' 200; then
	bad "load and attach" \
	    "the loader did not start; last lines of $LOG/loader.log:" \
	    "$(tail -5 "$LOG/loader.log")" \
	    "hint: a verifier error is printed above 'Failed to load and verify BPF skeleton'"
	echo
	echo "$pass passed, $fail failed (other tests skipped)"
	exit 1
fi
ok "load and attach"

# ---- [2-3] the transcript: cat is masked and reported ---------------------------
if cat_check "$UID_A" cat_masked.out "$LOG/expected_masked"; then
	MASK_OK=1
	ok "2-1 cat <locked> prints the payload"
else
	bad "2-1 cat <locked> prints the payload" \
	    "expected '$PAYLOAD' followed by NUL padding up to $SIZE bytes, got:" \
	    "$(show "$LOG/cat_masked.out")" \
	    "log:  $LOG/cat_masked.out"
fi

if wait_log "$(block_re '[0-9]+' "$UID_A" cat)"; then
	ok "2-3 [block] event for the masked cat"
else
	bad "2-3 [block] event for the masked cat" \
	    "expected a line like: [block] masked read by pid <pid> (uid $UID_A, comm cat)" \
	    "hint: reserve a struct event on rb, fill type/pid/uid/comm/success, submit" \
	    "log:  $LOG/loader.log"
fi

# ---- [4-5] buffer beyond read()'s return value is untouched -----------------------
if fl buf_full "$UID_A" masked "$LOCKED" "$PAYLOAD" 512; then
	ok "2-1 masked read(512): bytes past ret untouched" "ret=$SIZE"
else
	bad "2-1 masked read(512): bytes past ret untouched" \
	    "$(fails_of buf_full)" \
	    "hint: write back exactly ctx->ret bytes, not payload_len or max_payload_len" \
	    "log:  $LOG/buf_full.log"
fi

K=$((PLEN + (SIZE - PLEN) / 2))
if fl buf_short "$UID_A" masked "$LOCKED" "$PAYLOAD" "$K"; then
	ok "2-1 masked read($K) < file size: buffer intact" "ret=$K"
else
	bad "2-1 masked read($K) < file size: buffer intact" \
	    "$(fails_of buf_short)" \
	    "hint: the length to write is what read() returned, not the file size" \
	    "log:  $LOG/buf_short.log"
fi

# ---- [6-8] one process holding several fds ----------------------------------------
if fl multi_before "$UID_A" multi-before "$LOCKED" "$PAYLOAD" "$O1" "$C1" "$O2" "$C2"; then
	ok "2-1 multi fd: others opened before locked file"
else
	bad "2-1 multi fd: others opened before locked file" \
	    "open(other1), open(other2), open(locked), then read each fd:" \
	    "$(fails_of multi_before)" \
	    "hint: only the locked fd's reads may be rewritten; is map_buff_addrs left behind?" \
	    "log:  $LOG/multi_before.log"
fi

if fl multi_after "$UID_A" multi-after "$LOCKED" "$PAYLOAD" "$O1" "$C1" "$O2" "$C2"; then
	ok "2-1 multi fd: others opened after locked file"
else
	bad "2-1 multi fd: others opened after locked file" \
	    "open(locked), open(other1), open(other2), then read each fd:" \
	    "$(fails_of multi_after)" \
	    "hint: a later openat() of another file must not overwrite the recorded fd" \
	    "log:  $LOG/multi_after.log"
fi

if fl multi_close "$UID_A" multi-close "$LOCKED" "$PAYLOAD" "$O1" "$C1" "$O2" "$C2"; then
	ok "2-1 multi fd: closing another fd keeps the lock"
else
	bad "2-1 multi fd: closing another fd keeps the lock" \
	    "open(other1), open(other2), open(locked), close(other1), then read:" \
	    "$(fails_of multi_close)" \
	    "hint: close() of an unrelated fd must not drop the locked fd's entry" \
	    "log:  $LOG/multi_close.log"
fi

# ---- [9-10] names that share a prefix with the locked file ---------------------------
if needs_mask "2-1 '<locked>.bak', '<locked>2' are not masked"; then
msg=
fl prefix_bak "$UID_A" real "$P1" "$CP1" || msg="$msg$P1: $(fails_of prefix_bak)
"
PID1=$FLPID
fl prefix_two "$UID_A" real "$P2" "$CP2" || msg="$msg$P2: $(fails_of prefix_two)
"
PID2=$FLPID
if no_log "$(block_re "($PID1|$PID2)" '[0-9]+' fltest)"; then :; else
	msg="$msg[block] event reported for a prefix file (pid $PID1 or $PID2)
"
fi
if [ -z "$msg" ]; then
	ok "2-1 '<locked>.bak', '<locked>2' are not masked"
else
	bad "2-1 '<locked>.bak', '<locked>2' are not masked" \
	    "$msg" \
	    "hint: the opened path must end where locked_filename ends (compare the NUL too)" \
	    "logs: $LOG/prefix_bak.log $LOG/prefix_two.log"
fi
fi

if needs_mask "2-1 '${P3##*/}' (prefix of locked name) not masked"; then
if fl prefix_short "$UID_A" real "$P3" "$CP3" && no_log "$(block_re "$FLPID" '[0-9]+' fltest)"; then
	ok "2-1 '${P3##*/}' (prefix of locked name) not masked"
else
	bad "2-1 '${P3##*/}' (prefix of locked name) not masked" \
	    "$(fails_of prefix_short)" \
	    "hint: a shorter path that is a prefix of locked_filename is a different file" \
	    "log:  $LOG/prefix_short.log"
fi
fi

# ---- [11-12] things that must NOT unlock ------------------------------------------
as_uid "$UID_A" /bin/echo "nope_$R" > /dev/null
as_uid "$UID_A" /bin/echo "${PASS%?}" > /dev/null
if no_log '^\[unlock\]' && cat_check "$UID_A" cat_wrongpw.out "$LOG/expected_masked"; then
	ok "2-2 wrong passphrase does not unlock"
else
	bad "2-2 wrong passphrase does not unlock" \
	    "after 'echo nope_$R' and 'echo ${PASS%?}' (passphrase minus last char):" \
	    "$(grep '^\[unlock\]' "$LOG/loader.log")" \
	    "$(show "$LOG/cat_wrongpw.out")" \
	    "hint: all unlock_passwd_len bytes must match"
fi

as_uid "$UID_A" /usr/bin/printf '%s\n' "$PASS" > /dev/null
if no_log '^\[unlock\]' && cat_check "$UID_A" cat_printf.out "$LOG/expected_masked"; then
	ok "2-2 passphrase from printf (not echo/bash) ignored"
else
	bad "2-2 passphrase from printf (not echo/bash) ignored" \
	    "'/usr/bin/printf <passphrase>' unlocked the file" \
	    "hint: check comm is exactly \"echo\" or \"bash\""
fi

# ---- [13-14] echo <passphrase> unlocks UID A ----------------------------------------
as_uid "$UID_A" /bin/echo "$PASS" > /dev/null
if wait_log "$(unlock_re "$UID_A" echo)"; then
	ok "2-2/2-3 echo <passphrase> unlocks UID A" "$(grep -m1 '^\[unlock\]' "$LOG/loader.log")"
else
	bad "2-2/2-3 echo <passphrase> unlocks UID A" \
	    "expected a line like: [unlock] UID $UID_A whitelisted (pid <pid>, comm echo)" \
	    "hint: compare the first unlock_passwd_len bytes of the write() buffer" \
	    "log:  $LOG/loader.log"
fi

if needs_mask "2-2 UID A now reads the real contents"; then
msg=
cat_check "$UID_A" cat_unlocked.out "$LOG/expected_real" || msg="cat printed: $(show "$LOG/cat_unlocked.out")
"
fl real_a "$UID_A" real "$LOCKED" "$CONTENT" || msg="$msg$(fails_of real_a)
"
no_log "$(block_re "$FLPID" '[0-9]+' fltest)" || msg="${msg}[block] event still reported for pid $FLPID
"
if [ -z "$msg" ]; then
	ok "2-2 UID A now reads the real contents"
else
	bad "2-2 UID A now reads the real contents" "$msg" \
	    "hint: skip whitelisted UIDs in the read() path" \
	    "logs: $LOG/cat_unlocked.out $LOG/real_a.log"
fi
fi

# ---- [15-17] the unlock is per UID ---------------------------------------------------
if fl masked_b "$UID_B" masked "$LOCKED" "$PAYLOAD" && wait_log "$(block_re "$FLPID" "$UID_B" fltest)"; then
	ok "2-2 UID B is still locked"
else
	bad "2-2 UID B is still locked" \
	    "$(fails_of masked_b)" \
	    "expected the read by UID $UID_B to be masked and a [block] event for pid $FLPID" \
	    "hint: the whitelist is keyed by UID, not global" \
	    "log:  $LOG/masked_b.log"
fi

as_uid "$UID_B" bash -c "echo ${PASS}_and_more" > /dev/null 2>&1
if wait_log "$(unlock_re "$UID_B" bash)"; then
	ok "2-2 bash builtin 'echo <passphrase>...' unlocks B"
else
	bad "2-2 bash builtin 'echo <passphrase>...' unlocks B" \
	    "after: bash -c 'echo ${PASS}_and_more' as UID $UID_B" \
	    "expected a line like: [unlock] UID $UID_B whitelisted (pid <pid>, comm bash)" \
	    "hint: the builtin echo writes from comm \"bash\"; the write only has to BEGIN with the passphrase" \
	    "log:  $LOG/loader.log"
fi

if needs_mask "2-2 UID B now reads the real contents"; then
if fl real_b "$UID_B" real "$LOCKED" "$CONTENT"; then
	ok "2-2 UID B now reads the real contents"
else
	bad "2-2 UID B now reads the real contents" "$(fails_of real_b)" "log:  $LOG/real_b.log"
fi
fi

# ---- [18] unload ----------------------------------------------------------------------
kill -INT "$LOADER"
n=0
while kill -0 "$LOADER" 2> /dev/null && [ $n -lt 50 ]; do sleep 0.1; n=$((n + 1)); done
if [ -z "$MASK_OK" ]; then
	kill -0 "$LOADER" 2> /dev/null || LOADER=
	needs_mask "unload on Ctrl-C: file readable again"
elif kill -0 "$LOADER" 2> /dev/null; then
	bad "unload on Ctrl-C" "loader still running 5 s after SIGINT"
elif cmp -s "$LOCKED" "$LOG/expected_real"; then
	LOADER=
	ok "unload on Ctrl-C: file readable again"
else
	LOADER=
	bad "unload on Ctrl-C: file readable again" "$(show "$LOCKED")"
fi

echo
echo "$pass passed, $fail failed"
echo "logs: $LOG/  (parameters: $LOG/params)"
[ $fail -eq 0 ]
