// SPDX-License-Identifier: GPL-2.0
// twinnet: steer every TCP connection to a non-loopback IPv4 address inside a
// twin network namespace to one listening socket (the relay), keeping the
// original destination visible to it via getsockname(). Attached per netns
// (sk_lookup). The namespace also has a "local 0.0.0.0/0 dev lo" route so
// packets to any address are delivered locally in the first place.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define SK_DROP 0
#define SK_PASS 1

struct {
	__uint(type, BPF_MAP_TYPE_SOCKMAP);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} relay SEC(".maps");

SEC("sk_lookup")
int steer(struct bpf_sk_lookup *ctx)
{
	if (ctx->family != 2 /* AF_INET */ || ctx->protocol != 6 /* TCP */)
		return SK_PASS;
	__u32 ip = bpf_ntohl(ctx->local_ip4);
	if ((ip >> 24) == 127)
		return SK_PASS;  // loopback: the namespace's own local services
	__u32 k = 0;
	struct bpf_sock *sk = bpf_map_lookup_elem(&relay, &k);
	if (!sk)
		return SK_PASS;
	long err = bpf_sk_assign(ctx, sk, 0);
	bpf_sk_release(sk);
	return err ? SK_DROP : SK_PASS;
}

char LICENSE[] SEC("license") = "GPL";
