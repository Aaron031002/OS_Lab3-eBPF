// SPDX-License-Identifier: GPL-2.0
/*
 * runlen (TA test tool): how long does the target program run each time it
 * gets the CPU? Builds a histogram with 1 ms buckets.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

#define COMM_LEN	16
#define MAX_MS		64

const volatile char target_comm[COMM_LEN] = "hog";

/* thread ID -> time it was switched in (ns) */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, u32);
	__type(value, u64);
} start SEC(".maps");

/* hist_ms[i] = number of runs that lasted i ms (last bucket: MAX_MS - 1 or more) */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_MS);
	__type(key, u32);
	__type(value, u64);
} hist_ms SEC(".maps");

static bool is_target(const char *comm)
{
	int i;

	for (i = 0; i < COMM_LEN; i++) {
		if (comm[i] != target_comm[i])
			return false;
		if (comm[i] == '\0')
			return true;
	}
	return true;
}

SEC("tp/sched/sched_switch")
int handle_switch(struct trace_event_raw_sched_switch *ctx)
{
	char prev[COMM_LEN] = {}, next[COMM_LEN] = {};
	u64 now = bpf_ktime_get_ns();

	bpf_probe_read_kernel_str(prev, sizeof(prev), ctx->prev_comm);
	bpf_probe_read_kernel_str(next, sizeof(next), ctx->next_comm);

	if (is_target(prev)) {
		u32 tid = ctx->prev_pid;
		u64 *ts = bpf_map_lookup_elem(&start, &tid);

		if (ts) {
			u32 ms = (now - *ts) / 1000000;
			u64 *cnt;

			if (ms >= MAX_MS)
				ms = MAX_MS - 1;
			cnt = bpf_map_lookup_elem(&hist_ms, &ms);
			if (cnt)
				__sync_fetch_and_add(cnt, 1);
			bpf_map_delete_elem(&start, &tid);
		}
	}

	if (is_target(next)) {
		u32 tid = ctx->next_pid;

		bpf_map_update_elem(&start, &tid, &now, BPF_ANY);
	}
	return 0;
}
