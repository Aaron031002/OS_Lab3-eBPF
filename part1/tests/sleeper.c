// sleeper: sleep for <ms> milliseconds, <n> times.
//
// Every time it wakes up it is switched onto a CPU again, so it should
// show up in switch_count with roughly <n> switch-ins.
//
// usage: sleeper [n] [ms]      (default: 100 times, 10 ms)
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <sys/prctl.h>

int main(int argc, char **argv)
{
	int n = argc > 1 ? atoi(argv[1]) : 100;
	int ms = argc > 2 ? atoi(argv[2]) : 10;
	struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
	int i;

	prctl(PR_SET_NAME, "sleeper");
	printf("sleeper pid=%d n=%d ms=%d\n", getpid(), n, ms);
	fflush(stdout);

	for (i = 0; i < n; i++)
		nanosleep(&ts, NULL);
	return 0;
}
