// hog: use the CPU nonstop for <seconds> seconds (like `yes`).
//
// It never gives up the CPU by itself, so it is only switched out when
// something else needs the CPU.
//
// usage: hog [seconds]      (default: 3)
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <sys/prctl.h>

int main(int argc, char **argv)
{
	int sec = argc > 1 ? atoi(argv[1]) : 3;
	time_t end = time(NULL) + sec;
	volatile unsigned long x = 0;

	prctl(PR_SET_NAME, "hog");
	printf("hog pid=%d seconds=%d\n", getpid(), sec);
	fflush(stdout);

	while (time(NULL) < end)
		x++;
	return 0;
}
