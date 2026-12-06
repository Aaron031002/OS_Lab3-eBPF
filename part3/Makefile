# Part 3: MLFQ scheduler with sched_ext
#
#   make          build scx_mlfq and the test programs
#   make test     run the public tests (needs sudo)
#   make clean
#
# libbpf location can be overridden, e.g.
#   make LIBBPF_CFLAGS=-I/path/include LIBBPF_LDLIBS="/path/libbpf.a -lelf -lz"

ARCH    ?= $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/' -e 's/riscv64/riscv/')
CLANG   ?= clang
BPFTOOL ?= bpftool
CC      ?= gcc

LIBBPF_CFLAGS ?= $(shell pkg-config --cflags libbpf 2>/dev/null)
LIBBPF_LDLIBS ?= $(shell pkg-config --libs libbpf 2>/dev/null || echo -lbpf) -lelf -lz

BPF_CFLAGS := -g -O2 -mcpu=v3 -target bpf -D__TARGET_ARCH_$(ARCH) \
	      -Wno-missing-declarations -Wno-compare-distinct-pointer-types \
	      -I. -Iinclude -Iinclude/bpf-compat $(LIBBPF_CFLAGS)

TESTS := tests/hog tests/sleeper tests/runlen

all: scx_mlfq $(TESTS)

# kernel type definitions, generated from the running kernel's BTF
vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

# the scheduler
scx_mlfq.bpf.o: scx_mlfq.bpf.c vmlinux.h $(wildcard include/scx/*.h)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

scx_mlfq.bpf.skel.h: scx_mlfq.bpf.o
	$(BPFTOOL) gen skeleton $< name scx_mlfq > $@

scx_mlfq: scx_mlfq.c scx_mlfq.bpf.skel.h
	$(CC) -g -O2 -Wall -I. -Iinclude $(LIBBPF_CFLAGS) $< -o $@ $(LIBBPF_LDLIBS)

# test tools
tests/runlen.bpf.o: tests/runlen.bpf.c vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

tests/runlen.skel.h: tests/runlen.bpf.o
	$(BPFTOOL) gen skeleton $< name runlen_bpf > $@

tests/runlen: tests/runlen.c tests/runlen.skel.h
	$(CC) -g -O2 -Wall -Itests $(LIBBPF_CFLAGS) $< -o $@ $(LIBBPF_LDLIBS)

tests/hog: tests/hog.c
	$(CC) -O2 -Wall $< -o $@

tests/sleeper: tests/sleeper.c
	$(CC) -O2 -Wall $< -o $@

test: all
	sudo sh ./tests/test.sh

clean:
	rm -f scx_mlfq scx_mlfq.bpf.o scx_mlfq.bpf.skel.h $(TESTS) \
	      tests/runlen.bpf.o tests/runlen.skel.h
	rm -rf test-logs

.PHONY: all test clean
