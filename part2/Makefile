# Build filelocker (BPF part + user-space loader). Run inside the guest.
export PATH := $(PATH):/usr/sbin

CLANG   ?= clang
BPFTOOL ?= bpftool
CFLAGS  ?= -g -O2 -Wall

ARCH := $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/' -e 's/riscv64/riscv/')
BPF_CFLAGS := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -Wall -I.


TESTS := tests/fltest

all: filelocker $(TESTS)

# Generated from the running kernel's BTF, so it always matches the kernel.
vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

filelocker.bpf.o: filelocker.bpf.c vmlinux.h filelocker.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

filelocker.skel.h: filelocker.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

filelocker: filelocker.c filelocker.skel.h filelocker.h
	$(CC) $(CFLAGS) -I. filelocker.c -o $@ -lbpf -lelf -lz

tests/%: tests/%.c
	$(CC) $(CFLAGS) $< -o $@

test: all
	sudo sh ./tests/test.sh

clean:
	rm -f filelocker filelocker.bpf.o filelocker.skel.h vmlinux.h $(TESTS)
	rm -rf test-logs

.PHONY: all test clean
.DELETE_ON_ERROR:

