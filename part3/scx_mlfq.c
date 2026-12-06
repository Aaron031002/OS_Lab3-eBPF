/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Loader for scx_mlfq (given; do not modify). Based on scx_simple.c.
 *
 *   sudo ./scx_mlfq [-s 2,4,8] [-b 200] [-v]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <assert.h>
#include <libgen.h>
#include <bpf/bpf.h>
#include <scx/common.h>
#include "scx_mlfq.bpf.skel.h"

#define NR_LEVELS	3	/* must match MLFQ_NR_LEVELS in scx_mlfq.bpf.c */

/* must match enum mlfq_stat_idx in scx_mlfq.bpf.c */
enum {
	MLFQ_STAT_ENQ0,
	MLFQ_STAT_ENQ1,
	MLFQ_STAT_ENQ2,
	MLFQ_STAT_DEMOTE,
	MLFQ_STAT_BOOST,
	MLFQ_NR_STATS,
};

const char help_fmt[] =
"A three-level MLFQ sched_ext scheduler.\n"
"\n"
"Usage: %s [-s S0,S1,S2] [-b BOOST] [-v]\n"
"\n"
"  -s S0,S1,S2   time slice of each level in ms (default 2,4,8)\n"
"  -b BOOST      boost period in ms (default 200)\n"
"  -v            Print libbpf debug messages\n"
"  -h            Display this help and exit\n";

static bool verbose;
static volatile int exit_req;

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
	if (level == LIBBPF_DEBUG && !verbose)
		return 0;
	return vfprintf(stderr, format, args);
}

static void sigint_handler(int sig)
{
	exit_req = 1;
}

/* "3,6,12" -> slice_ns[] in ns */
static int parse_slices(const char *arg, __u64 *slice_ns)
{
	char buf[64], *tok, *save;
	int i = 0;

	snprintf(buf, sizeof(buf), "%s", arg);
	for (tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
		long ms = strtol(tok, NULL, 10);

		if (i >= NR_LEVELS || ms <= 0)
			return -1;
		slice_ns[i++] = (__u64)ms * 1000 * 1000;
	}
	return i == NR_LEVELS ? 0 : -1;
}

static void read_stats(struct scx_mlfq *skel, __u64 *stats)
{
	int nr_cpus = libbpf_num_possible_cpus();
	assert(nr_cpus > 0);
	__u64 cnts[MLFQ_NR_STATS][nr_cpus];
	__u32 idx;

	memset(stats, 0, sizeof(stats[0]) * MLFQ_NR_STATS);

	for (idx = 0; idx < MLFQ_NR_STATS; idx++) {
		int ret, cpu;

		ret = bpf_map_lookup_elem(bpf_map__fd(skel->maps.stats),
					  &idx, cnts[idx]);
		if (ret < 0)
			continue;
		for (cpu = 0; cpu < nr_cpus; cpu++)
			stats[idx] += cnts[idx][cpu];
	}
}

int main(int argc, char **argv)
{
	struct scx_mlfq *skel;
	struct bpf_link *link;
	__u32 opt;
	__u64 ecode;
	int i;

	libbpf_set_print(libbpf_print_fn);
	signal(SIGINT, sigint_handler);
	signal(SIGTERM, sigint_handler);
restart:
	optind = 1;
	skel = SCX_OPS_OPEN(mlfq_ops, scx_mlfq);

	/* parameters live in .rodata, so they must be set before loading */
	while ((opt = getopt(argc, argv, "s:b:vh")) != -1) {
		switch (opt) {
		case 's':
			if (parse_slices(optarg, (__u64 *)skel->rodata->slice_ns)) {
				fprintf(stderr, "-s needs %d positive values in ms, e.g. -s 2,4,8\n", NR_LEVELS);
				return 1;
			}
			break;
		case 'b':
			if (atol(optarg) <= 0) {
				fprintf(stderr, "-b needs a positive value in ms\n");
				return 1;
			}
			skel->rodata->boost_ns = (__u64)atol(optarg) * 1000 * 1000;
			break;
		case 'v':
			verbose = true;
			break;
		default:
			fprintf(stderr, help_fmt, basename(argv[0]));
			return opt != 'h';
		}
	}

	printf("slices:");
	for (i = 0; i < NR_LEVELS; i++)
		printf(" %llu", (unsigned long long)skel->rodata->slice_ns[i] / 1000000);
	printf(" ms, boost: %llu ms\n", (unsigned long long)skel->rodata->boost_ns / 1000000);

	SCX_OPS_LOAD(skel, mlfq_ops, scx_mlfq, uei);
	link = SCX_OPS_ATTACH(skel, mlfq_ops, scx_mlfq);

	while (!exit_req && !UEI_EXITED(skel, uei)) {
		__u64 stats[MLFQ_NR_STATS];

		read_stats(skel, stats);
		printf("enq L0=%llu L1=%llu L2=%llu demote=%llu boost=%llu\n",
		       stats[MLFQ_STAT_ENQ0], stats[MLFQ_STAT_ENQ1],
		       stats[MLFQ_STAT_ENQ2], stats[MLFQ_STAT_DEMOTE],
		       stats[MLFQ_STAT_BOOST]);
		fflush(stdout);
		sleep(1);
	}

	bpf_link__destroy(link);
	ecode = UEI_REPORT(skel, uei);
	scx_mlfq__destroy(skel);

	if (UEI_ECODE_RESTART(ecode))
		goto restart;
	return 0;
}
