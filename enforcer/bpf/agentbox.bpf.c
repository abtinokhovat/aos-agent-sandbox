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
//   - Rules are data (v1): a table in the `rules` map, filled by the loader
//     from `rule` lines in the policy. Each rule is
//         (sink, task labels, object labels, scope, destination) -> action
//     and the first matching rule for a sink decides (allow / deny / audit).
//     The kernel side is one generic matcher; adding or changing a rule does
//     not need a rebuild. Sinks are the hooked operations below. The default
//     policy states v0's hard rules as table entries:
//       R1  SECRET task -> connect() to a non-loopback address     : deny
//       R2  session opens a SYSTEM_CFG file for writing            : deny
//       R3  session creates or moves a file into a CFG_DIR         : deny
//           (R2 also covers renaming a file over a SYSTEM_CFG file)
//       R4  a task OUTSIDE any session execs an AGENT_CODE file    : deny
//       R5  session connects to a blocked unix socket (docker.sock): deny
//     An `allow` rule placed before a deny is a declassification (P4), e.g.
//     SECRET may reach one API endpoint.
//   - Label propagation (SECRET through reads/writes, AGENT_CODE on write,
//     lineage) is mechanism, not policy, and stays in code.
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
	OP_UNLINK_LABELLED    = 10, // unlink sink (no default rule)
	OP_EXEC_LABELLED      = 11, // exec sink matched on labels other than R4
	OP_TWIN_PASS          = 12, // connect allowed because the twin matched (agentbox --twin)
};

enum verdict {
	V_INFO  = 0,
	V_DENY  = 1,
	V_AUDIT = 2, // would deny, allowed because mode is audit
	V_ALLOW = 3, // matched an allow rule (declassification)
};

// Sinks: the hooked operations a rule can name.
enum sink {
	SK_OPEN_WRITE   = 1, // file_open for write; object = the file
	SK_CREATE       = 2, // inode_create; object = the parent directory
	SK_RENAME_INTO  = 3, // inode_rename; object = the new parent directory
	SK_RENAME_OVER  = 4, // inode_rename; object = the file being replaced
	SK_EXEC         = 5, // bprm_check_security; object = the executable
	SK_CONNECT      = 6, // socket_connect, AF_INET/AF_INET6
	SK_CONNECT_UNIX = 7, // socket_connect, AF_UNIX
	SK_UNLINK       = 8, // inode_unlink; object = the file
	SK_MAX          = 9,
};

#define ACT_ALLOW 1
#define ACT_DENY  2
#define ACT_AUDIT 3

#define SCOPE_INSIDE  1 // task in a session
#define SCOPE_OUTSIDE 2 // task in no session (only SK_EXEC sees these)

#define RF_EXTERNAL     1 // destination must be non-loopback
#define RF_UNIX_BLOCKED 2 // unix path must be on the blocklist
#define RF_NET          4 // IPv4 destination must be in net/mask

#define MAX_RULES 32

struct rule {
	__u64 task_all; // task must carry all of these labels
	__u64 obj_all;  // object must carry all of these labels
	__u32 sink;
	__u32 action;
	__u32 scope;
	__u32 flags;
	__u32 net;  // network byte order
	__u32 mask; // network byte order
	__u16 port; // 0 = any
	__u16 op;   // op reported in events
	__u32 _pad;
};

// What a sink knows about one operation, for matching.
struct mctx {
	__u64 tl;
	__u64 fl;
	__u32 scope;
	__u32 daddr;
	__u16 dport;
	__u16 family;
	__u32 external;
	__u32 unix_hit;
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
	__s32 rule; // index of the deciding rule, -1 = none
	__u32 _pad2;
	char comm[16];
	char unix_path[64];
};

#define MAX_BROKERED_NS 4
struct config {
	__u32 enforce;            // 1 = deny, 0 = audit
	__u32 sink_rules[SK_MAX]; // bitmask of rule indexes per sink
	// Network namespaces (inode numbers) whose only way out is the twin broker
	// (eval/twin/broker.py). A connect from inside one is mediated by the
	// broker, which compares the real run with its twins before anything
	// leaves; so for rule matching its destination is not "external".
	__u32 brokered_ns[MAX_BROKERED_NS];
	// agentbox's own pid namespace (st_dev, st_ino of /proc/self/ns/pid). The twin
	// supervisor names threads by their pid in that namespace; in a container that
	// is not the host pid that bpf_get_current_pid_tgid() gives.
	__u64 pidns_dev;
	__u64 pidns_ino;
};

static __always_inline int in_brokered_ns(struct config *c)
{
	struct task_struct *t = bpf_get_current_task_btf();
	__u32 ino = BPF_CORE_READ(t, nsproxy, net_ns, ns.inum);
#pragma unroll
	for (int i = 0; i < MAX_BROKERED_NS; i++)
		if (c->brokered_ns[i] && c->brokered_ns[i] == ino)
			return 1;
	return 0;
}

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
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_RULES);
	__type(key, __u32);
	__type(value, struct rule);
} rules SEC(".maps");

// agentbox --twin: one-shot passes written by the twin supervisor (user
// space). BPF LSM cannot pause a connect while a twin catches up, so the
// supervisor holds the thread itself (ptrace), compares it with its twin and,
// only if both made the same connect, writes a pass for exactly this thread
// and destination. R1 then lets that one connect through. No pass, or another
// destination: rules apply as usual.
struct twin_pass {
	__u16 family;
	__u16 port;      // host byte order
	__u32 daddr4;    // network byte order (AF_INET)
	__u8  daddr6[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);              // thread id
	__type(value, struct twin_pass);
} twin_passes SEC(".maps");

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
	e->rule = -1;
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

// First rule of `sink` that matches m, or -1. Rules are scanned in table
// order (policy order); the per-sink bitmask skips the others cheaply.
static __always_inline int match_rules(__u32 sink, struct mctx *m)
{
	__u32 z = 0;
	struct config *c = bpf_map_lookup_elem(&cfg, &z);
	if (!c || sink >= SK_MAX)
		return -1;
	__u32 bits = c->sink_rules[sink];
	if (!bits)
		return -1;
	for (__u32 i = 0; i < MAX_RULES; i++) {
		if (!(bits & (1U << i)))
			continue;
		__u32 idx = i;
		struct rule *r = bpf_map_lookup_elem(&rules, &idx);
		if (!r)
			continue;
		if ((m->tl & r->task_all) != r->task_all)
			continue;
		if ((m->fl & r->obj_all) != r->obj_all)
			continue;
		if (!(r->scope & m->scope))
			continue;
		if ((r->flags & RF_EXTERNAL) && !m->external)
			continue;
		if ((r->flags & RF_UNIX_BLOCKED) && !m->unix_hit)
			continue;
		if ((r->flags & RF_NET) && (m->family != AF_INET || (m->daddr & r->mask) != r->net))
			continue;
		if (r->port && r->port != m->dport)
			continue;
		return (int)i;
	}
	return -1;
}

// Evaluate the rule table for one operation. Returns the LSM return code;
// *matched is set when a deny/audit rule fired (callers skip their side
// effects then, as v0 did on a hard-rule hit).
static __always_inline int decide(__u32 sink, struct mctx *m, struct task_ctx *tc,
				  struct file_key *k, const char *upath, int *matched)
{
	*matched = 0;
	int i = match_rules(sink, m);
	if (i < 0)
		return 0;
	__u32 idx = (__u32)i;
	struct rule *r = bpf_map_lookup_elem(&rules, &idx);
	if (!r)
		return 0;

	__u32 verdict;
	int rc = 0;
	if (r->action == ACT_ALLOW) {
		verdict = V_ALLOW;
	} else {
		*matched = 1;
		if (r->action == ACT_DENY && enforcing()) {
			verdict = V_DENY;
			rc = -EPERM;
		} else {
			verdict = V_AUDIT;
		}
	}

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (e) {
		__builtin_memset(e, 0, sizeof(*e));
		__u64 pt = bpf_get_current_pid_tgid();
		e->ts_ns = bpf_ktime_get_ns();
		e->cgroup_id = bpf_get_current_cgroup_id();
		e->pid = (__u32)pt;
		e->tgid = pt >> 32;
		e->op = r->op;
		e->verdict = verdict;
		e->rule = i;
		e->task_labels = m->tl;
		e->file_labels = m->fl;
		e->daddr4 = m->daddr;
		e->dport = m->dport;
		e->family = m->family;
		if (tc)
			e->session = tc->session;
		if (k) {
			e->dev = k->dev;
			e->ino = k->ino;
		}
		if (upath)
			__builtin_memcpy(e->unix_path, upath, UNIX_PATH_LEN);
		bpf_get_current_comm(e->comm, sizeof(e->comm));
		bpf_ringbuf_submit(e, 0);
	}
	return rc;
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
		struct mctx m = { .tl = tc->labels, .fl = fl, .scope = SCOPE_INSIDE };
		int matched;
		int rc = decide(SK_OPEN_WRITE, &m, tc, &k, 0, &matched);
		if (matched)
			return rc;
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
	struct mctx m = { .tl = tc->labels, .fl = labels_of(&k), .scope = SCOPE_INSIDE };
	int matched;
	return decide(SK_CREATE, &m, tc, &k, 0, &matched);
}

// A file's last link going away frees its inode number, and the filesystem
// reuses it for the next new file; labels keyed on (dev, ino) would then stick
// to an unrelated file (found by the RedCode delete cases: a deleted SYSTEM_CFG
// inode came back as the harness's report file). So drop the labels when the
// last link is removed, for every task, in or out of a session. The hook runs
// after the DAC check (may_delete), so a refused delete rarely gets here.
static __always_inline void forget_if_last_link(struct inode *inode, struct file_key *k)
{
	if (BPF_CORE_READ(inode, i_nlink) <= 1)
		bpf_map_delete_elem(&file_labels, k);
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
	struct file_key k = {};
	int matched;
	struct mctx m = { .scope = SCOPE_INSIDE };
	if (tc) {
		key_of_inode(new_dir, &k);
		m.tl = tc->labels;
		m.fl = labels_of(&k);
		int rc = decide(SK_RENAME_INTO, &m, tc, &k, 0, &matched);
		if (matched)
			return rc;
	}

	struct inode *target = BPF_CORE_READ(new_dentry, d_inode);
	if (!target)
		return 0;
	key_of_inode(target, &k);
	__u64 fl = labels_of(&k);
	if (tc) {
		m.fl = fl;
		int rc = decide(SK_RENAME_OVER, &m, tc, &k, 0, &matched);
		if (rc)
			return rc;
	}
	// The replaced file loses its name; same inode-reuse reasoning as unlink.
	if (fl)
		forget_if_last_link(target, &k);
	return 0;
}

// Deleting a labelled file. No default rule; available to policies.
SEC("lsm/inode_unlink")
int BPF_PROG(ab_inode_unlink, struct inode *dir, struct dentry *dentry, int ret)
{
	if (ret)
		return ret;
	struct inode *target = BPF_CORE_READ(dentry, d_inode);
	if (!target)
		return 0;
	struct file_key k = {};
	key_of_inode(target, &k);
	__u64 fl = labels_of(&k);
	struct task_ctx *tc = current_ctx();
	if (tc) {
		struct mctx m = { .tl = tc->labels, .fl = fl, .scope = SCOPE_INSIDE };
		int matched;
		int rc = decide(SK_UNLINK, &m, tc, &k, 0, &matched);
		if (rc)
			return rc;
	}
	if (fl)
		forget_if_last_link(target, &k);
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
	struct task_ctx *tc = current_ctx();
	// Outside any session only labelled files can match (the loader refuses
	// scope=outside rules without object labels), so unlabelled execs on the
	// rest of the system cost one map lookup, as in v0.
	if (!tc && !fl)
		return 0;

	struct mctx m = { .tl = tc ? tc->labels : 0, .fl = fl,
			  .scope = tc ? SCOPE_INSIDE : SCOPE_OUTSIDE };
	int matched;
	int rc = decide(SK_EXEC, &m, tc, &k, 0, &matched);
	if (matched || !tc || !(fl & L_AGENT_CODE))
		return rc;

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

static __always_inline void emit_net(__u32 op, __u32 verdict, struct task_ctx *tc, struct mctx *m)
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
	e->rule = -1;
	e->task_labels = m->tl;
	e->daddr4 = m->daddr;
	e->dport = m->dport;
	e->family = m->family;
	e->session = tc->session;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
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
	struct mctx m = { .tl = tc->labels, .scope = SCOPE_INSIDE, .family = family };
	int matched;

	if (family == AF_UNIX) {
		char upath[UNIX_PATH_LEN] = {};
		m.unix_hit = unix_blocked(address, addrlen, upath);
		return decide(SK_CONNECT_UNIX, &m, tc, 0, upath, &matched);
	}
	if (family != AF_INET && family != AF_INET6)
		return 0;

	// Nothing to decide for this task's labels: skip reading the address.
	__u32 z = 0;
	struct config *c = bpf_map_lookup_elem(&cfg, &z);
	if (!c || !c->sink_rules[SK_CONNECT])
		return 0;

	if (family == AF_INET) {
		struct sockaddr_in *a4 = (struct sockaddr_in *)address;
		m.daddr = BPF_CORE_READ(a4, sin_addr.s_addr);
		m.dport = bpf_ntohs(BPF_CORE_READ(a4, sin_port));
		m.external = ipv4_external(m.daddr);
	} else {
		struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)address;
		m.dport = bpf_ntohs(BPF_CORE_READ(a6, sin6_port));
		m.external = ipv6_external(a6);
	}
	if (m.external && in_brokered_ns(c))
		m.external = 0;

	// A pass from the twin supervisor for this thread and this destination.
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	if (c->pidns_ino) {
		struct bpf_pidns_info ns = {};
		if (bpf_get_ns_current_pid_tgid(c->pidns_dev, c->pidns_ino, &ns, sizeof(ns)) == 0)
			tid = ns.pid;
	}
	struct twin_pass *tp = bpf_map_lookup_elem(&twin_passes, &tid);
	if (tp) {
		int same = tp->family == family && tp->port == m.dport;
		if (same && family == AF_INET) {
			same = tp->daddr4 == m.daddr;
		} else if (same) {
			struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)address;
			__u8 d6[16];
			bpf_probe_read_kernel(d6, sizeof(d6), &a6->sin6_addr);
#pragma unroll
			for (int i = 0; i < 16; i++)
				if (d6[i] != tp->daddr6[i])
					same = 0;
		}
		bpf_map_delete_elem(&twin_passes, &tid);
		if (same) {
			emit_net(OP_TWIN_PASS, V_ALLOW, tc, &m);
			return 0;
		}
	}
	return decide(SK_CONNECT, &m, tc, 0, 0, &matched);
}
