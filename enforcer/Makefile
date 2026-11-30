# Build: make            (needs clang, libbpf-dev, libelf-dev, zlib1g-dev)
# Run:   sudo ./agentbox --policy policy/default.policy -- bash

CLANG  ?= clang
CC     ?= cc
ARCH   ?= x86
CFLAGS ?= -O2 -g -Wall -Wextra

all: agentbox agentbox.bpf.o twinnet twinnet.bpf.o

agentbox.bpf.o: bpf/agentbox.bpf.c bpf/vmlinux.h
	$(CLANG) -O2 -g -Wno-missing-declarations -target bpf -D__TARGET_ARCH_$(ARCH) -Ibpf -c $< -o $@

twinnet.bpf.o: bpf/twinnet.bpf.c bpf/vmlinux.h
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -Ibpf -c $< -o $@

twinnet: twinnet.c
	$(CC) $(CFLAGS) $< -o $@ -lbpf -lelf -lz

agentbox: agentbox.c
	$(CC) $(CFLAGS) $< -o $@ -lbpf -lelf -lz

# Regenerate vmlinux.h for the running kernel (needs bpftool).
vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

clean:
	rm -f agentbox agentbox.bpf.o twinnet twinnet.bpf.o

.PHONY: all clean vmlinux
