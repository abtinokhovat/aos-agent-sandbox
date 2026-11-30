// SPDX-License-Identifier: GPL-2.0
// twinnet: attach bpf/twinnet.bpf.o to the current network namespace and put
// the listening socket passed as fd N into its sockmap; then wait for SIGTERM.
//   twinnet OBJ FD     (run inside the twin netns by eval/twin/relay.py)
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

int main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "usage: twinnet OBJ LISTEN_FD\n");
		return 2;
	}
	struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
	if (!obj || bpf_object__load(obj)) {
		fprintf(stderr, "twinnet: load %s failed\n", argv[1]);
		return 1;
	}
	int mfd = bpf_object__find_map_fd_by_name(obj, "relay");
	__u32 k = 0;
	__u64 v = (__u64)atoi(argv[2]);
	if (bpf_map_update_elem(mfd, &k, &v, BPF_ANY)) {
		perror("twinnet: sockmap update");
		return 1;
	}
	int nsfd = open("/proc/self/ns/net", O_RDONLY);
	struct bpf_program *p = bpf_object__find_program_by_name(obj, "steer");
	struct bpf_link *l = bpf_program__attach_netns(p, nsfd);
	if (!l) {
		perror("twinnet: attach");
		return 1;
	}
	sigset_t s;
	sigemptyset(&s);
	sigaddset(&s, SIGTERM);
	sigaddset(&s, SIGINT);
	sigprocmask(SIG_BLOCK, &s, NULL);
	int sig;
	sigwait(&s, &sig);
	bpf_link__destroy(l);
	return 0;
}
