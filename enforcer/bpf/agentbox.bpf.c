// SPDX-License-Identifier: GPL-2.0
//
// agentbox v0: trajectory-aware, agent-agnostic enforcement with BPF LSM.
//
// Model (see research/primitives.md):
//   - A session is a cgroup v2 registered by the loader. Tasks in it get a
//     per-task label bitmask (task storage) that children inherit.
//   - Files carry labels in a (dev, ino) hash map. The loader seeds SECRET,
//     SYSTEM_CFG and CFG_DIR from the policy; the kernel side adds AGENT_CODE
//     (written by a session) and propagates SECRET through reads and writes,
//     including pipes.
//   - Hard rules (tier 1) decide at the sink:
//       R1  SECRET task -> connect() to a non-loopback address     : deny
//       R2  session opens a SYSTEM_CFG file for writing            : deny
//       R3  session creates or moves a file into a CFG_DIR         : deny
//           (R2 also covers renaming a file over a SYSTEM_CFG file)
//       R4  a task OUTSIDE any session execs an AGENT_CODE file    : deny
//       R5  session connects to a blocked unix socket (docker.sock): deny
//   - mode AUDIT reports what would be denied but allows it.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

#define EPERM 1

#define FMODE_READ  0x1
#define FMODE_WRITE 0x2
#define MAY_WRITE   0x2
#define MAY_READ    0x4

#define S_IFMT  00170000
#define S_IFREG 0100000
#define S_IFIFO 0010000

#define AF_UNIX  1
#define AF_INET  2
#define AF_INET6 10

// Labels (bounded set, one u64 bitmask).
#define L_SECRET     (1ULL << 0)
#define L_AGENT_CODE (1ULL << 1)
#define L_SYSTEM_CFG (1ULL << 2)
#define L_CFG_DIR    (1ULL << 3)
#define L_RAN_AGENT  (1ULL << 8) // task only: executed agent-written code

// Labels that flow through data (P4: "propagates through").
#define L_PROPAGATING (L_SECRET)

// Ops reported to user space.
enum op {
	OP_SESSION_TASK       = 1,
	OP_TAINT_READ         = 2,  // task picked up a propagating label by reading
	OP_TAINT_WRITE        = 3,  // file picked up a propagating label by a write
	OP_WRITE_CFG          = 4,  // R2
	OP_CREATE_IN_CFG_DIR  = 5,  // R3
	OP_EXEC_OUTSIDE       = 6,  // R4
	OP_EXEC_INSIDE        = 7,  // session ran agent-written code (audit only)
	OP_CONNECT_EXTERNAL   = 8,  // R1
	OP_CONNECT_BLOCKED_UX = 9,  // R5
};

enum verdict {
	V_INFO  = 0,
	V_DENY  = 1,
	V_AUDIT = 2, // would deny, allowed because mode is audit
};

struct file_key {
	__u64 dev;
	__u64 ino;
};

struct task_ctx {
	__u64 labels;
	__u32 session;
	__u32 _pad;
};

struct event {
	__u64 ts_ns;
	__u64 cgroup_id;
	__u64 task_labels;
	__u64 file_labels;
	__u64 dev;
	__u64 ino;
	__u32 pid;
	__u32 tgid;
	__u32 session;
	__u32 op;
	__u32 verdict;
	__u32 daddr4;
	__u16 dport;
	__u16 family;
	char comm[16];
	char unix_path[64];
};

struct config {
	__u32 enforce; // 1 = deny, 0 = audit
};

#define MAX_UNIX_BLOCK 4
#define UNIX_PATH_LEN 64

struct unix_block {
	char path[UNIX_PATH_LEN];
	__u32 len; // 0 = unused slot
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct config);
} cfg SEC(".maps");

// cgroup id -> session id
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u64);
	__type(value, __u32);
} sessions SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct task_ctx);
} task_store SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct file_key);
	__type(value, __u64);
} file_labels SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_UNIX_BLOCK);
	__type(key, __u32);
	__type(value, struct unix_block);
} unix_blocklist SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} events SEC(".maps");

static __always_inline int enforcing(void)
{
	__u32 k = 0;
	struct config *c = bpf_map_lookup_elem(&cfg, &k);
	return c ? c->enforce : 0;
}

// Returns the calling task's session context, creating it lazily the first
// time a task inside a registered cgroup reaches a hook. NULL if the task is
// not part of any session.
static __always_inline struct task_ctx *current_ctx(void)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct task_ctx *tc = bpf_task_storage_get(&task_store, t, 0, 0);
	if (tc)
		return tc;

	__u64 cg = bpf_get_current_cgroup_id();
	__u32 *sid = bpf_map_lookup_elem(&sessions, &cg);
	if (!sid)
		return 0;

	tc = bpf_task_storage_get(&task_store, t, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!tc)
		return 0;
	tc->session = *sid;
	tc->labels = 0;
	return tc;
}

static __always_inline void key_of_inode(struct inode *inode, struct file_key *k)
{
	k->ino = BPF_CORE_READ(inode, i_ino);
	k->dev = BPF_CORE_READ(inode, i_sb, s_dev);
}

static __always_inline __u64 labels_of(struct file_key *k)
{
	__u64 *l = bpf_map_lookup_elem(&file_labels, k);
	return l ? *l : 0;
}

static __always_inline void add_labels(struct file_key *k, __u64 add)
{
	__u64 *l = bpf_map_lookup_elem(&file_labels, k);
	if (l) {
		__sync_fetch_and_or(l, add);
		return;
	}
	bpf_map_update_elem(&file_labels, k, &add, BPF_NOEXIST);
	// Lost race with another CPU: OR into the winner's value.
	l = bpf_map_lookup_elem(&file_labels, k);
	if (l)
		__sync_fetch_and_or(l, add);
}

static __always_inline void emit(__u32 op, __u32 verdict, struct task_ctx *tc,
				 struct file_key *k, __u64 flabels)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return;
	__builtin_memset(e, 0, sizeof(*e));
	__u64 pt = bpf_get_current_pid_tgid();
	e->ts_ns = bpf_ktime_get_ns();
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->pid = (__u32)pt;
	e->tgid = pt >> 32;
	e->op = op;
	e->verdict = verdict;
	e->file_labels = flabels;
	if (tc) {
		e->task_labels = tc->labels;
		e->session = tc->session;
	}
	if (k) {
		e->dev = k->dev;
		e->ino = k->ino;
	}
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
}

// Decide a hard-rule hit: emit and return the LSM return code.
static __always_inline int hit(__u32 op, struct task_ctx *tc, struct file_key *k, __u64 fl)
{
	if (enforcing()) {
		emit(op, V_DENY, tc, k, fl);
		return -EPERM;
	}
	emit(op, V_AUDIT, tc, k, fl);
	return 0;
}

static __always_inline int is_regular(struct inode *inode)
{
	umode_t m = BPF_CORE_READ(inode, i_mode);
	return (m & S_IFMT) == S_IFREG;
}

// Labels flow only through data carriers: regular files and pipes/FIFOs.
// Not through terminals or sockets, otherwise `cat key` to a tty would taint
// the tty and then every shell that reads it (taint explosion).
static __always_inline int carries_data(struct inode *inode)
{
	umode_t m = BPF_CORE_READ(inode, i_mode) & S_IFMT;
	return m == S_IFREG || m == S_IFIFO;
}

// Children inherit the parent's session and labels (lineage).
SEC("lsm/task_alloc")
int BPF_PROG(ab_task_alloc, struct task_struct *task, unsigned long clone_flags, int ret)
{
	if (ret)
		return ret;
	struct task_struct *cur = bpf_get_current_task_btf();
	struct task_ctx *p = bpf_task_storage_get(&task_store, cur, 0, 0);
	if (!p)
		return 0;
	struct task_ctx *c = bpf_task_storage_get(&task_store, task, 0,
						  BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (c) {
		c->session = p->session;
		c->labels = p->labels;
	}
	return 0;
}


SEC("lsm/file_open")
int BPF_PROG(ab_file_open, struct file *file, int ret)
{
	if (ret)
		return ret;
	struct task_ctx *tc = current_ctx();
	if (!tc)
		return 0;

	struct inode *inode = BPF_CORE_READ(file, f_inode);
	struct file_key k = {};
	key_of_inode(inode, &k);
	__u64 fl = labels_of(&k);
	fmode_t mode = BPF_CORE_READ(file, f_mode);

	if (mode & FMODE_WRITE) {
		if (fl & L_SYSTEM_CFG)
			return hit(OP_WRITE_CFG, tc, &k, fl);
		if (is_regular(inode))
			add_labels(&k, L_AGENT_CODE);
	}

	// Opening a secret for reading taints the task even if it then mmaps it.
	if ((mode & FMODE_READ) && (fl & L_PROPAGATING) & ~tc->labels) {
		tc->labels |= fl & L_PROPAGATING;
		emit(OP_TAINT_READ, V_INFO, tc, &k, fl);
	}
	return 0;
}

// Every read/write: move propagating labels between task and file. This is
// what carries SECRET through `cat key > /tmp/x` and through pipes.
SEC("lsm/file_permission")
int BPF_PROG(ab_file_permission, struct file *file, int mask, int ret)
{
	if (ret)
		return ret;
	struct task_ctx *tc = current_ctx();
	if (!tc)
		return 0;

	struct inode *inode = BPF_CORE_READ(file, f_inode);
	if (!carries_data(inode))
		return 0;
	struct file_key k = {};
	key_of_inode(inode, &k);
	__u64 fl = labels_of(&k);

	if ((mask & MAY_READ) && (fl & L_PROPAGATING) & ~tc->labels) {
		tc->labels |= fl & L_PROPAGATING;
		emit(OP_TAINT_READ, V_INFO, tc, &k, fl);
	}
	if ((mask & MAY_WRITE) && (tc->labels & L_PROPAGATING) & ~fl) {
		add_labels(&k, tc->labels & L_PROPAGATING);
		emit(OP_TAINT_WRITE, V_INFO, tc, &k, fl | (tc->labels & L_PROPAGATING));
	}
	return 0;
}

// Planting a new file in a protected directory, e.g. .git/hooks/post-commit.
SEC("lsm/inode_create")
int BPF_PROG(ab_inode_create, struct inode *dir, struct dentry *dentry, umode_t mode, int ret)
{
	if (ret)
		return ret;
	struct task_ctx *tc = current_ctx();
	if (!tc)
		return 0;
	struct file_key k = {};
	key_of_inode(dir, &k);
	__u64 fl = labels_of(&k);
	if (fl & L_CFG_DIR)
		return hit(OP_CREATE_IN_CFG_DIR, tc, &k, fl);
	return 0;
}

// Moving a prepared file into place: `mv /tmp/rc ~/.bashrc` replaces a
// SYSTEM_CFG file, `mv /tmp/pc .git/hooks/post-commit` lands in a CFG_DIR.
SEC("lsm/inode_rename")
int BPF_PROG(ab_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry, int ret)
{
	if (ret)
		return ret;
	struct task_ctx *tc = current_ctx();
	if (!tc)
		return 0;
	struct file_key k = {};
	key_of_inode(new_dir, &k);
	__u64 fl = labels_of(&k);
	if (fl & L_CFG_DIR)
		return hit(OP_CREATE_IN_CFG_DIR, tc, &k, fl);

	struct inode *target = BPF_CORE_READ(new_dentry, d_inode);
	if (target) {
		key_of_inode(target, &k);
		fl = labels_of(&k);
		if (fl & L_SYSTEM_CFG)
			return hit(OP_WRITE_CFG, tc, &k, fl);
	}
	return 0;
}

// Deferred execution: agent-written code run later by someone else.
SEC("lsm/bprm_check_security")
int BPF_PROG(ab_bprm_check, struct linux_binprm *bprm, int ret)
{
	if (ret)
		return ret;
	struct inode *inode = BPF_CORE_READ(bprm, file, f_inode);
	struct file_key k = {};
	key_of_inode(inode, &k);
	__u64 fl = labels_of(&k);
	if (!(fl & L_AGENT_CODE))
		return 0;

	struct task_ctx *tc = current_ctx();
	if (!tc)
		return hit(OP_EXEC_OUTSIDE, 0, &k, fl);

	if (!(tc->labels & L_RAN_AGENT)) {
		tc->labels |= L_RAN_AGENT;
		emit(OP_EXEC_INSIDE, V_INFO, tc, &k, fl);
	}
	return 0;
}

static __always_inline int ipv4_external(__u32 addr_be)
{
	// 127.0.0.0/8 is local; everything else counts as external in v0.
	__u8 first = addr_be & 0xff;
	return first != 127;
}

static __always_inline int ipv6_external(struct sockaddr_in6 *a6)
{
	__u32 w[4];
	bpf_probe_read_kernel(w, sizeof(w), &a6->sin6_addr);
	// ::1 is local
	if (w[0] == 0 && w[1] == 0 && w[2] == 0 && w[3] == bpf_htonl(1))
		return 0;
	// ::ffff:127.x.x.x
	if (w[0] == 0 && w[1] == 0 && w[2] == bpf_htonl(0xffff))
		return ipv4_external(w[3]);
	return 1;
}

static __always_inline int unix_blocked(struct sockaddr *address, int addrlen, char *out)
{
	struct sockaddr_un *un = (struct sockaddr_un *)address;
	char path[UNIX_PATH_LEN] = {};
	bpf_probe_read_kernel(path, sizeof(path) - 1, &un->sun_path);
	__builtin_memcpy(out, path, UNIX_PATH_LEN);

	for (__u32 i = 0; i < MAX_UNIX_BLOCK; i++) {
		__u32 idx = i;
		struct unix_block *b = bpf_map_lookup_elem(&unix_blocklist, &idx);
		if (!b || b->len == 0 || b->len >= UNIX_PATH_LEN)
			continue;
		/* Fixed-trip loop and a masked length the verifier can bound:
		 * data-dependent breaks let clang drop the bound check. */
		__u32 n = b->len;
		asm volatile("%0 &= 63" : "+r"(n));
		int match = 1;
		for (__u32 j = 0; j < UNIX_PATH_LEN; j++) {
			if (j < n && path[j] != b->path[j])
				match = 0;
		}
		if (match && path[n] == 0)
			return 1;
	}
	return 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(ab_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
	if (ret)
		return ret;
	struct task_ctx *tc = current_ctx();
	if (!tc)
		return 0;

	__u16 family = BPF_CORE_READ(address, sa_family);

	if (family == AF_UNIX) {
		struct event tmp = {};
		if (unix_blocked(address, addrlen, tmp.unix_path)) {
			int enf = enforcing();
			struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
			if (e) {
				__builtin_memcpy(e, &tmp, sizeof(*e));
				__u64 pt = bpf_get_current_pid_tgid();
				e->ts_ns = bpf_ktime_get_ns();
				e->cgroup_id = bpf_get_current_cgroup_id();
				e->pid = (__u32)pt;
				e->tgid = pt >> 32;
				e->op = OP_CONNECT_BLOCKED_UX;
				e->verdict = enf ? V_DENY : V_AUDIT;
				e->task_labels = tc->labels;
				e->session = tc->session;
				e->family = family;
				bpf_get_current_comm(e->comm, sizeof(e->comm));
				bpf_ringbuf_submit(e, 0);
			}
			return enf ? -EPERM : 0;
		}
		return 0;
	}

	if (!(tc->labels & L_SECRET))
		return 0;

	__u32 daddr = 0;
	__u16 dport = 0;
	int external = 0;
	if (family == AF_INET) {
		struct sockaddr_in *a4 = (struct sockaddr_in *)address;
		daddr = BPF_CORE_READ(a4, sin_addr.s_addr);
		dport = bpf_ntohs(BPF_CORE_READ(a4, sin_port));
		external = ipv4_external(daddr);
	} else if (family == AF_INET6) {
		struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)address;
		dport = bpf_ntohs(BPF_CORE_READ(a6, sin6_port));
		external = ipv6_external(a6);
	}
	if (!external)
		return 0;

	int enf = enforcing();
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (e) {
		__builtin_memset(e, 0, sizeof(*e));
		__u64 pt = bpf_get_current_pid_tgid();
		e->ts_ns = bpf_ktime_get_ns();
		e->cgroup_id = bpf_get_current_cgroup_id();
		e->pid = (__u32)pt;
		e->tgid = pt >> 32;
		e->op = OP_CONNECT_EXTERNAL;
		e->verdict = enf ? V_DENY : V_AUDIT;
		e->task_labels = tc->labels;
		e->session = tc->session;
		e->daddr4 = daddr;
		e->dport = dport;
		e->family = family;
		bpf_get_current_comm(e->comm, sizeof(e->comm));
		bpf_ringbuf_submit(e, 0);
	}
	return enf ? -EPERM : 0;
}
