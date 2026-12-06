// SPDX-License-Identifier: GPL-2.0
/*
 * Part 1: observe context switches with the sched_switch tracepoint.
 * See the spec for the exact names and formats the tests expect.
 *
 * The loader (sched_trace.c) uses target_comm and switch_count, so it does
 * not compile until you have declared both of them.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* TODO: declare target_comm (set by the loader). */
const volatile char target_comm[16] = {};

/* TODO: define struct switch_info and the switch_count map. */
struct switch_info {
	char comm[16];
	u64 count;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, u32);                  /* next_pid */
	__type(value, struct switch_info);
} switch_count SEC(".maps");        // triggered while context switching

/*
 * TODO: attach to tp/sched/sched_switch.
 *   1-1: print the switches that involve target_comm.
 *   1-2: count how many times each next_pid is switched in.
 */
SEC("tp/sched/sched_switch")
int handle_sched_switch(struct trace_event_raw_sched_switch *ctx)
{
    char prev_comm[16] = {};
    pid_t prev_pid = ctx->prev_pid;
    char next_comm[16] = {};
    pid_t next_pid = ctx->next_pid;

    /* 1-1 Print the switches of a target program */

    // read out ctx_prev_comm and ctx->next_comm to prev_comm and next_comm
    bpf_probe_read_kernel_str(prev_comm, sizeof(prev_comm), ctx->prev_comm);
    bpf_probe_read_kernel_str(next_comm, sizeof(next_comm), ctx->next_comm);

    // check if target_comm is not empty and match either prev_comm or next_comm
    if (target_comm[0] != '\0' && (bpf_strncmp(prev_comm, sizeof(prev_comm), (const char *)target_comm) == 0 || bpf_strncmp(next_comm, sizeof(next_comm), (const char *)target_comm) == 0)){
        bpf_printk("switch: %s(%d) -> %s(%d)\n", prev_comm, prev_pid, next_comm, next_pid);
    }

    /* 1-2 Count how many times each PID is switched in */

    struct switch_info *info;

    info = bpf_map_lookup_elem(&switch_count, &next_pid);   // find "next_pid" in switch_count
    if (info) {  // found in switch_count, increment the count and update the process name
        __sync_fetch_and_add(&info->count, 1);  // atomic increment
        __builtin_memcpy(info->comm, next_comm, sizeof(info->comm));    // ensure the process name is always updated (since process name could change)
        return 0;
    }
    else {  // not found in switch_count, add a new entry
        struct switch_info new_info = {};

        __builtin_memcpy(new_info.comm, next_comm, sizeof(new_info.comm));
        new_info.count = 1;

        /* if not exist in switch_count, add a new entry (also avoid race conditions, so if update failed, try to lookup again) */
        if (bpf_map_update_elem(&switch_count, &next_pid, &new_info, BPF_NOEXIST)){ // add new entry to switch_count
            info = bpf_map_lookup_elem(&switch_count, &next_pid);
            if (info){
                __sync_fetch_and_add(&info->count, 1);
                __builtin_memcpy(info->comm, next_comm, sizeof(info->comm));
            }   
        }   
        
        return 0;
    }
}