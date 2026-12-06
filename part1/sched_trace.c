// SPDX-License-Identifier: GPL-2.0
/*
 * Loader for Part 1 (given to students).
 *
 *   sudo ./sched_trace [-t comm] [-n top]
 *
 *   -t comm   print switches that involve this program to trace_pipe (1-1)
 *   -n top    how many rows of switch_count to print (default 15)
 *
 * Runs until Ctrl-C, then prints switch_count sorted by count (1-2).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "sched_trace.skel.h"

#define COMM_LEN 16

/* must match struct switch_info in sched_trace.bpf.c */
struct switch_info {
	char comm[COMM_LEN];
	__u64 count;
};

struct row {
	__u32 pid;
	struct switch_info info;
};

static volatile int exit_req;

static void sig_handler(int sig)
{
	exit_req = 1;
}

static int cmp_row(const void *a, const void *b)
{
	const struct row *ra = a, *rb = b;

	if (ra->info.count != rb->info.count)
		return ra->info.count < rb->info.count ? 1 : -1;
	return ra->pid < rb->pid ? -1 : 1;
}

static void print_switch_count(int map_fd, int top)
{
	struct row *rows = NULL;
	size_t n = 0, cap = 0;
	__u32 key, next_key, *prev = NULL;
	int i;

	while (bpf_map_get_next_key(map_fd, prev, &next_key) == 0) {
		if (n == cap) {
			cap = cap ? cap * 2 : 256;
			rows = realloc(rows, cap * sizeof(*rows));
			if (!rows)
				return;
		}
		if (bpf_map_lookup_elem(map_fd, &next_key, &rows[n].info) == 0) {
			rows[n].pid = next_key;
			n++;
		}
		key = next_key;
		prev = &key;
	}

	qsort(rows, n, sizeof(*rows), cmp_row);

	printf("\n%-8s %-16s %s\n", "PID", "COMM", "SWITCH-IN");
	for (i = 0; i < (int)n && i < top; i++)
		printf("%-8u %-16.16s %llu\n", rows[i].pid, rows[i].info.comm,
		       (unsigned long long)rows[i].info.count);
	printf("(%zu PIDs in total)\n", n);
	free(rows);
}

int main(int argc, char **argv)
{
	struct sched_trace_bpf *skel;
	const char *target = NULL;
	int top = 15, opt, err;

	while ((opt = getopt(argc, argv, "t:n:h")) != -1) {
		switch (opt) {
		case 't':
			target = optarg;
			break;
		case 'n':
			top = atoi(optarg);
			break;
		default:
			fprintf(stderr, "usage: %s [-t comm] [-n top]\n", argv[0]);
			return opt != 'h';
		}
	}

	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

	skel = sched_trace_bpf__open();
	if (!skel) {
		fprintf(stderr, "failed to open BPF object\n");
		return 1;
	}

	/* must be set before load: .rodata is frozen after that */
	if (target)
		strncpy((char *)skel->rodata->target_comm, target, COMM_LEN - 1);

	err = sched_trace_bpf__load(skel);
	if (err) {
		fprintf(stderr, "failed to load BPF object: %d (run with sudo?)\n", err);
		goto out;
	}

	err = sched_trace_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "failed to attach: %d\n", err);
		goto out;
	}

	printf("attached. target=%s\n", target ? target : "(none)");
	if (target)
		printf("1-1: sudo cat /sys/kernel/debug/tracing/trace_pipe\n");
	printf("Ctrl-C to stop and print switch_count\n");
	fflush(stdout);

	while (!exit_req)
		pause();

	print_switch_count(bpf_map__fd(skel->maps.switch_count), top);
out:
	sched_trace_bpf__destroy(skel);
	return err != 0;
}
