// SPDX-License-Identifier: GPL-2.0
/*
 * runlen (TA test tool): load runlen.bpf.o, wait for SIGINT, then print
 * "<ms> <count>" for every non-empty histogram bucket.
 *
 *   sudo ./tests/runlen [comm]      (default: hog)
 */
#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "runlen.skel.h"

#define MAX_MS 64

static volatile int exit_req;

static void sig_handler(int sig)
{
	exit_req = 1;
}

int main(int argc, char **argv)
{
	struct runlen_bpf *skel;
	__u32 ms;
	int fd;

	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

	skel = runlen_bpf__open();
	if (!skel)
		return 1;
	if (argc > 1)
		strncpy((char *)skel->rodata->target_comm, argv[1], 15);
	if (runlen_bpf__load(skel) || runlen_bpf__attach(skel)) {
		fprintf(stderr, "runlen: failed to load/attach\n");
		runlen_bpf__destroy(skel);
		return 1;
	}
	printf("ready\n");
	fflush(stdout);

	while (!exit_req)
		pause();

	fd = bpf_map__fd(skel->maps.hist_ms);
	for (ms = 0; ms < MAX_MS; ms++) {
		__u64 cnt = 0;

		if (bpf_map_lookup_elem(fd, &ms, &cnt) == 0 && cnt)
			printf("%u %llu\n", ms, (unsigned long long)cnt);
	}
	runlen_bpf__destroy(skel);
	return 0;
}
