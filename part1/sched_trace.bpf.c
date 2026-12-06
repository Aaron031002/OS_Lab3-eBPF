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

/*
 * TODO: attach to tp/sched/sched_switch.
 *   1-1: print the switches that involve target_comm.
 *   1-2: count how many times each next_pid is switched in.
 */
