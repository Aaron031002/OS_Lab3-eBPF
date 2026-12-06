#!/bin/sh
# Part 1 public tests.
#
#   make test            (or: sudo ./tests/test.sh)
#
# Do not read trace_pipe in another terminal while the tests run:
# trace_pipe can only be read by one reader, and the tests need it.

cd "$(dirname "$0")/.." || exit 1

LOG=test-logs
N=100				# sleeper wakes up N times
MIN=$((N * 95 / 100))		# accepted switch-in count range
MAX=$((N * 150 / 100))

pass=0
fail=0

ok()   { printf '%-44s PASS  %s\n' "$1" "$2"; pass=$((pass + 1)); }
bad()  { printf '%-44s FAIL\n' "$1"; shift; for l in "$@"; do printf '      %s\n' "$l"; done; fail=$((fail + 1)); }

if [ "$(id -u)" != 0 ]; then
	echo "please run as root: sudo ./tests/test.sh"
	exit 1
fi

TRACE=/sys/kernel/debug/tracing/trace_pipe
[ -e "$TRACE" ] || TRACE=/sys/kernel/tracing/trace_pipe

rm -rf "$LOG"
mkdir -p "$LOG"
echo "== Part 1 public tests =="

# ---- [1] load and attach --------------------------------------------------
./sched_trace -t sleeper -n 100000 > "$LOG/loader.log" 2>&1 &
LOADER=$!

i=0
while [ $i -lt 20 ] && ! grep -q '^attached' "$LOG/loader.log"; do
	if ! kill -0 $LOADER 2>/dev/null; then
		break
	fi
	sleep 1
	i=$((i + 1))
done

if ! grep -q '^attached' "$LOG/loader.log"; then
	bad "[1/4] load and attach" \
	    "the loader did not start; last lines of $LOG/loader.log:" \
	    "$(tail -5 "$LOG/loader.log")" \
	    "hint: a verifier error is printed above the 'failed to load' line"
	kill $LOADER 2>/dev/null
	echo
	echo "$pass passed, $fail failed (other tests skipped)"
	[ -n "$SUDO_UID" ] && chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$LOG" 2>/dev/null
	exit 1
fi
ok "[1/4] load and attach"

# ---- run the workload while capturing trace_pipe ---------------------------
timeout 6 cat "$TRACE" > "$LOG/trace.log" &
CAT=$!
sleep 1
./tests/sleeper $N 10 > "$LOG/sleeper.log"
SPID=$(sed -n 's/.*pid=\([0-9]*\).*/\1/p' "$LOG/sleeper.log")
sleep 1
kill $CAT 2>/dev/null
wait $CAT 2>/dev/null

kill -INT $LOADER
wait $LOADER

# ---- [2] 1-1: sleeper switched in ------------------------------------------
if grep -q -- "-> sleeper($SPID)" "$LOG/trace.log"; then
	ok "[2/4] 1-1 prints switches INTO sleeper" "e.g. $(grep -m1 -o -- "switch: .*-> sleeper($SPID)" "$LOG/trace.log")"
else
	bad "[2/4] 1-1 prints switches INTO sleeper" \
	    "expected a line like: switch: <prev>(<pid>) -> sleeper($SPID)" \
	    "hint: check the bpf_printk format and that you compare next_comm with target_comm" \
	    "log:  $LOG/trace.log"
fi

# ---- [3] 1-1: sleeper switched out -----------------------------------------
if grep -q "switch: sleeper($SPID) ->" "$LOG/trace.log"; then
	ok "[3/4] 1-1 prints switches OUT OF sleeper"
else
	bad "[3/4] 1-1 prints switches OUT OF sleeper" \
	    "expected a line like: switch: sleeper($SPID) -> <next>(<pid>)" \
	    "hint: you must also print when prev_comm is the target" \
	    "log:  $LOG/trace.log"
fi

# ---- [4] 1-2: switch_count of sleeper --------------------------------------
LINE=$(awk -v p="$SPID" '$1 == p' "$LOG/loader.log")
COMM=$(echo "$LINE" | awk '{print $2}')
COUNT=$(echo "$LINE" | awk '{print $3}')

if [ -z "$LINE" ]; then
	bad "[4/4] 1-2 switch_count for sleeper" \
	    "PID $SPID (sleeper) is not in switch_count" \
	    "hint: use next_pid as the key and insert it the first time you see it" \
	    "log:  $LOG/loader.log"
elif [ "$COMM" != "sleeper" ]; then
	bad "[4/4] 1-2 switch_count for sleeper" \
	    "PID $SPID has comm '$COMM', expected 'sleeper'" \
	    "hint: a new process starts with its parent's name (here: test.sh) and gets" \
	    "      its own name only after exec(); update comm on every switch-in"
elif [ "$COUNT" -lt $MIN ] || [ "$COUNT" -gt $MAX ]; then
	bad "[4/4] 1-2 switch_count for sleeper" \
	    "count = $COUNT, expected $MIN..$MAX (sleeper woke up $N times)" \
	    "hint: count switch-INs (next_pid), once per switch, with an atomic add"
else
	ok "[4/4] 1-2 switch_count for sleeper" "pid=$SPID count=$COUNT (expected $MIN..$MAX)"
fi

# let the student delete the logs without sudo
[ -n "$SUDO_UID" ] && chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$LOG" 2>/dev/null

echo
echo "$pass passed, $fail failed"
echo "logs: $LOG/"
[ $fail -eq 0 ]
