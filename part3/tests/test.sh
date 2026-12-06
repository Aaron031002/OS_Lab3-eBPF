#!/bin/sh
# Part 3 public tests.
#
#   make test            (or: sudo sh ./tests/test.sh)
#
# Tests 4 and 5 run the scheduler with other parameters (-s 3,6,12 / -b 100)
# to make sure slice_ns[] and boost_ns are not hardcoded.

cd "$(dirname "$0")/.." || exit 1

LOG=test-logs
pass=0
fail=0
LOADER=

ok()  { printf '%-46s PASS  %s\n' "$1" "$2"; pass=$((pass + 1)); }
bad() { printf '%-46s FAIL\n' "$1"; shift; for l in "$@"; do printf '      %s\n' "$l"; done; fail=$((fail + 1)); }

finish() {
	[ -n "$LOADER" ] && kill -INT "$LOADER" 2>/dev/null && wait "$LOADER" 2>/dev/null
	# let the student delete the logs without sudo
	[ -n "$SUDO_UID" ] && chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$LOG" 2>/dev/null
	echo
	echo "$pass passed, $fail failed"
	echo "logs: $LOG/"
	[ $fail -eq 0 ]
	exit $?
}

if [ "$(id -u)" != 0 ]; then
	echo "please run as root: sudo sh ./tests/test.sh"
	exit 1
fi

# ---- helpers ------------------------------------------------------------------

# start_mlfq <log> [args...]: start the scheduler and wait until it is enabled
start_mlfq() {
	log=$1; shift
	./scx_mlfq "$@" > "$log" 2>&1 &
	LOADER=$!
	i=0
	while [ $i -lt 30 ]; do
		if [ "$(cat /sys/kernel/sched_ext/state 2>/dev/null)" = enabled ] &&
		   grep -q '^enq' "$log"; then
			return 0
		fi
		kill -0 "$LOADER" 2>/dev/null || break
		sleep 1
		i=$((i + 1))
	done
	return 1
}

stop_mlfq() {
	kill -INT "$LOADER" 2>/dev/null
	wait "$LOADER" 2>/dev/null
	LOADER=
}

# lines <log>: number of statistics lines printed so far (one per second)
lines() { grep -c '^enq' "$1"; }

# wait_new_line <log>: wait until the loader prints one more statistics line
wait_new_line() {
	n=$(lines "$1")
	i=0
	while [ "$(lines "$1")" -le "$n" ] && [ $i -lt 30 ]; do
		sleep 1
		i=$((i + 1))
	done
}

# stat <log> <name>: last value of a counter, e.g. stat log demote
stat() { grep '^enq' "$1" | tail -1 | sed -n "s/.*$2=\([0-9]*\).*/\1/p"; }

# two CPU-bound tasks on the same CPU, so that slices really run out
two_hogs() {
	taskset -c 1 ./tests/hog "$1" > /dev/null &
	h=$!
	taskset -c 1 ./tests/hog "$1" > /dev/null
	wait $h		# only the hog: a bare "wait" would also wait for the scheduler
}

kicked_out() { grep -m1 '^EXIT:' "$1"; }

rm -rf "$LOG"
mkdir -p "$LOG"
trap finish INT TERM
echo "== Part 3 public tests =="

# ---- [1] load and attach --------------------------------------------------------
L1="$LOG/1-load.log"
if start_mlfq "$L1"; then
	ok "[1/5] load and attach" "state=enabled ops=$(cat /sys/kernel/sched_ext/root/ops 2>/dev/null)"
else
	bad "[1/5] load and attach" \
	    "the scheduler did not start; last lines of $L1:" \
	    "$(tail -5 "$L1")" \
	    "hint: a verifier error is printed above; run 'sudo ./scx_mlfq -v' for the full log"
	stop_mlfq
	echo "(other tests skipped)"
	finish
fi

# ---- [2] keeps running ------------------------------------------------------------
if timeout 60 ./tests/sleeper 300 10 > /dev/null && sleep 2 && kill -0 "$LOADER" 2>/dev/null &&
   [ -z "$(kicked_out "$L1")" ]; then
	ok "[2/5] tasks keep running, not kicked out"
else
	bad "[2/5] tasks keep running, not kicked out" \
	    "$(kicked_out "$L1" || echo "sleeper did not finish in time")" \
	    "hint: every runnable task must be put into a DSQ (TODO 3) and taken out again (TODO 4)" \
	    "log:  $L1"
	stop_mlfq
	echo "(other tests skipped)"
	finish
fi

# ---- [3] demotion ---------------------------------------------------------------------
wait_new_line "$L1"
d0=$(stat "$L1" demote); l20=$(stat "$L1" L2)
two_hogs 4
wait_new_line "$L1"; wait_new_line "$L1"
d1=$(stat "$L1" demote); l21=$(stat "$L1" L2)
dd=$((d1 - d0)); dl2=$((l21 - l20))
stop_mlfq

if [ $dd -ge 10 ] && [ $dl2 -ge 100 ]; then
	ok "[3/5] demotion (2 hogs on CPU 1)" "demote +$dd, L2 +$dl2"
else
	bad "[3/5] demotion (2 hogs on CPU 1)" \
	    "demote +$dd (expected >= 10), L2 +$dl2 (expected >= 100)" \
	    "hint: a task that used up its slice should go down one level (TODO 5)" \
	    "log:  $L1"
fi

# ---- [4] slice of each level (non-default slices) ------------------------------------
L4="$LOG/4-slice.log"
H4="$LOG/4-runlen.txt"
if start_mlfq "$L4" -s 3,6,12; then
	./tests/runlen hog > "$H4" 2>&1 &
	RL=$!
	i=0
	while ! grep -q ready "$H4" && [ $i -lt 20 ]; do sleep 1; i=$((i + 1)); done
	two_hogs 4
	kill -INT $RL; wait $RL
	stop_mlfq

	total=$(awk '$1 ~ /^[0-9]+$/ {s += $2} END {print s + 0}' "$H4")
	in3=$(awk '$1 >= 3 && $1 <= 5 {s += $2} END {print s + 0}' "$H4")
	in6=$(awk '$1 >= 6 && $1 <= 8 {s += $2} END {print s + 0}' "$H4")
	in12=$(awk '$1 >= 12 && $1 <= 14 {s += $2} END {print s + 0}' "$H4")

	if [ "$total" -gt 0 ] && [ $in3 -ge 3 ] && [ $in6 -ge 3 ] && [ $((in12 * 100)) -ge $((total * 40)) ]; then
		ok "[4/5] slice of each level (-s 3,6,12)" "runs: 3ms=$in3 6ms=$in6 12ms=$in12 / $total"
	else
		bad "[4/5] slice of each level (-s 3,6,12)" \
		    "expected runs of about 3, 6 and 12 ms (most at 12 ms); got 3ms=$in3 6ms=$in6 12ms=$in12 / $total" \
		    "hint: use slice_ns[level] when inserting a task; do not hardcode 2/4/8 ms" \
		    "histogram (ms count): $(tr '\n' ' ' < "$H4")"
	fi
else
	bad "[4/5] slice of each level (-s 3,6,12)" "the scheduler did not start, see $L4"
	stop_mlfq
fi

# ---- [5] priority boost (non-default period) -----------------------------------------
L5="$LOG/5-boost.log"
if start_mlfq "$L5" -b 100; then
	wait_new_line "$L5"
	b0=$(stat "$L5" boost); n0=$(lines "$L5")
	two_hogs 4
	wait_new_line "$L5"
	b1=$(stat "$L5" boost); n1=$(lines "$L5")
	stop_mlfq
	db=$((b1 - b0)); dn=$((n1 - n0))

	if [ $dn -gt 0 ] && [ $db -ge $((6 * dn)) ] && [ $db -le $((12 * dn)) ]; then
		ok "[5/5] priority boost (-b 100)" "$db boosts in ~$dn s (expected ~10/s)"
	else
		bad "[5/5] priority boost (-b 100)" \
		    "$db boosts in ~$dn s, expected about 10 per second" \
		    "hint: boost every boost_ns; tasks waiting in DSQ 1/2 must go back to DSQ 0 (TODO 6)" \
		    "log:  $L5"
	fi
else
	bad "[5/5] priority boost (-b 100)" "the scheduler did not start, see $L5"
	stop_mlfq
fi

finish
