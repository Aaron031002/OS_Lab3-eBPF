# Part 1: sched_switch tracer
#
#   make          build sched_trace and the test programs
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

TESTS := tests/sleeper tests/hog

all: sched_trace $(TESTS)

# kernel type definitions, generated from the running kernel's BTF
vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

# BPF program: C -> BPF bytecode
sched_trace.bpf.o: sched_trace.bpf.c vmlinux.h
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -Wno-missing-declarations $(LIBBPF_CFLAGS) -I. -c $< -o $@

# skeleton: lets the loader open/load/attach the BPF program
sched_trace.skel.h: sched_trace.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

# loader
sched_trace: sched_trace.c sched_trace.skel.h
	$(CC) -g -O2 -Wall $(LIBBPF_CFLAGS) -I. $< -o $@ $(LIBBPF_LDLIBS)

tests/%: tests/%.c
	$(CC) -O2 -Wall $< -o $@

test: all
	sudo sh ./tests/test.sh

clean:
	rm -f sched_trace sched_trace.bpf.o sched_trace.skel.h $(TESTS)
	rm -rf test-logs

.PHONY: all test clean
