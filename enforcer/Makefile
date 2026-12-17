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

# agentbox links the twin supervisor (ostwin/ostwin.c) for --twin.
ostwin/ostwin-core.o: ostwin/ostwin.c ostwin/ostwin.h
	$(CC) $(CFLAGS) -Wno-format-truncation -DOSTWIN_NO_MAIN -c $< -o $@

agentbox: agentbox.c ostwin/ostwin-core.o ostwin/ostwin.h
	$(CC) $(CFLAGS) agentbox.c ostwin/ostwin-core.o -o $@ -lbpf -lelf -lz

# Static copies for machines with an older glibc (BashArena task images are Ubuntu 22.04):
# same sources and BPF objects, written to static/ (the loader finds its .bpf.o next to itself).
STATIC_LIBS = -Wl,-Bstatic -lbpf -lelf -lz -lzstd
static: agentbox.bpf.o twinnet.bpf.o ostwin/ostwin-core.o
	mkdir -p static
	$(CC) $(CFLAGS) -static agentbox.c ostwin/ostwin-core.o -o static/agentbox $(STATIC_LIBS)
	$(CC) $(CFLAGS) -static twinnet.c -o static/twinnet $(STATIC_LIBS)
	cp agentbox.bpf.o twinnet.bpf.o static/

# Regenerate vmlinux.h for the running kernel (needs bpftool).
vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

# OS-level twin proof of concept (ptrace + seccomp; no BPF needed). See ostwin/README.md.
ostwin: ostwin/ostwin
ostwin/ostwin: ostwin/ostwin.c
	$(CC) $(CFLAGS) -Wno-format-truncation $< -o $@

clean:
	rm -rf ostwin/ostwin ostwin/ostwin-core.o agentbox agentbox.bpf.o twinnet twinnet.bpf.o static

.PHONY: all clean vmlinux static ostwin
