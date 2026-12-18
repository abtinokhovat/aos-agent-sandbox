// SPDX-License-Identifier: GPL-2.0
//
// agentbox: loads the BPF LSM enforcer, seeds file labels from a policy,
// starts a command inside a fresh cgroup v2 session and logs every decision
// as JSON lines.
//
//   sudo ./agentbox [--audit] [--policy FILE]... [--log FILE] [--hold]
//                   [--uid N --gid N] -- command [args...]
//
// --policy may be given several times; files are read in order, and rules
// keep that order (first match wins), so an exceptions file goes first.
//
// --audit  report what would be denied, deny nothing
// --hold   keep enforcing after the command exits, until SIGINT/SIGTERM
//          (needed to catch deferred execution, e.g. a planted git hook)
// --brokered-netns NSPATH  (up to 4) a network namespace whose only way out
//          is the twin broker (eval/twin/); connects from inside it are not
//          "external" for rule matching, the broker decides instead
// --twin   OS-level twin (ostwin/): when a session process opens a file the
//          kernel labels SECRET, fork it there; its copy reads a fake. A
//          connect R1 would deny goes out only if the copy made the same
//          connect (one-shot pass in the twin_passes map); every send of the
//          real process is compared with its copy's. --twin-wait SEC bounds
//          how long the real process waits for its copy (default 10).

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <getopt.h>
#include <glob.h>
#include <libgen.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include "ostwin/ostwin.h"

#define L_SECRET     (1ULL << 0)
#define L_AGENT_CODE (1ULL << 1)
#define L_SYSTEM_CFG (1ULL << 2)
#define L_CFG_DIR    (1ULL << 3)
#define L_RAN_AGENT  (1ULL << 8)

struct file_key {
	uint64_t dev;
	uint64_t ino;
};

struct event {
	uint64_t ts_ns;
	uint64_t cgroup_id;
	uint64_t task_labels;
	uint64_t file_labels;
	uint64_t dev;
	uint64_t ino;
	uint32_t pid;
	uint32_t tgid;
	uint32_t session;
	uint32_t op;
	uint32_t verdict;
	uint32_t daddr4;
	uint16_t dport;
	uint16_t family;
	int32_t rule;
	uint32_t _pad2;
	char comm[16];
	char unix_path[64];
};

struct unix_block {
	char path[64];
	uint32_t len;
};

static const char *op_names[] = {
	[1] = "session_task",
	[2] = "taint_read",
	[3] = "taint_write",
	[4] = "write_system_cfg",
	[5] = "create_in_cfg_dir",
	[6] = "exec_agent_code_outside_session",
	[7] = "exec_agent_code_in_session",
	[8] = "connect_external_with_secret",
	[9] = "connect_blocked_unix_socket",
	[10] = "unlink_labelled_file",
	[11] = "exec_labelled_file",
	[12] = "twin_pass_connect",
};
static const char *verdict_names[] = { "info", "deny", "audit_would_deny", "allow_rule" };

// ---- rule table (must match agentbox.bpf.c) ----
enum { SK_OPEN_WRITE = 1, SK_CREATE, SK_RENAME_INTO, SK_RENAME_OVER, SK_EXEC, SK_CONNECT,
       SK_CONNECT_UNIX, SK_UNLINK, SK_MAX };
#define ACT_ALLOW 1
#define ACT_DENY  2
#define ACT_AUDIT 3
#define SCOPE_INSIDE  1
#define SCOPE_OUTSIDE 2
#define RF_EXTERNAL     1
#define RF_UNIX_BLOCKED 2
#define RF_NET          4
#define MAX_RULES 32

struct rule {
	uint64_t task_all;
	uint64_t obj_all;
	uint32_t sink;
	uint32_t action;
	uint32_t scope;
	uint32_t flags;
	uint32_t net;
	uint32_t mask;
	uint16_t port;
	uint16_t op;
	uint32_t _pad;
};

#define MAX_BROKERED_NS 4
struct config {
	uint32_t enforce;
	uint32_t sink_rules[SK_MAX];
	uint32_t brokered_ns[MAX_BROKERED_NS];
	uint64_t pidns_dev;     // agentbox's pid namespace: the twin's thread ids are in it
	uint64_t pidns_ino;
};

static struct rule rules_tab[MAX_RULES];
static char rule_ids[MAX_RULES][32];
static int n_rules;

// v0's hard rules, used when no policy file defines any rule.
static const char *default_rules[] = {
	"R1 deny connect task=SECRET dest=external",
	"R2 deny open_write obj=SYSTEM_CFG",
	"R2 deny rename_over obj=SYSTEM_CFG",
	"R3 deny create obj=CFG_DIR",
	"R3 deny rename_into obj=CFG_DIR",
	"R4 deny exec obj=AGENT_CODE scope=outside",
	"R5 deny connect_unix unix=blocked",
};

// Seeded inodes, so the log can name files instead of printing inode numbers.
#define MAX_NAMED 4096
static struct {
	struct file_key k;
	char path[PATH_MAX];
} named[MAX_NAMED];
static int n_named;

static int fd_file_labels, fd_unix;
static int n_unix;
static FILE *logf;
static volatile sig_atomic_t stop;
static uint64_t counts[4];

static void die(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	fprintf(stderr, "agentbox: ");
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
	va_end(ap);
	exit(1);
}

static void on_signal(int sig) { (void)sig; stop = 1; }

static uint64_t kernel_dev(dev_t d)
{
	// Kernel-internal dev_t is MKDEV(ma, mi) = ma << 20 | mi.
	return ((uint64_t)major(d) << 20) | minor(d);
}

static const char *name_of(uint64_t dev, uint64_t ino)
{
	for (int i = 0; i < n_named; i++)
		if (named[i].k.dev == dev && named[i].k.ino == ino)
			return named[i].path;
	return NULL;
}

static int label_path(const char *path, uint64_t add)
{
	struct stat st;
	if (stat(path, &st) != 0)
		return -1;
	struct file_key k = { .dev = kernel_dev(st.st_dev), .ino = st.st_ino };
	uint64_t v = 0;
	bpf_map_lookup_elem(fd_file_labels, &k, &v);
	v |= add;
	if (bpf_map_update_elem(fd_file_labels, &k, &v, BPF_ANY) != 0)
		die("label %s: %s", path, strerror(errno));
	if (n_named < MAX_NAMED) {
		named[n_named].k = k;
		snprintf(named[n_named].path, PATH_MAX, "%s", path);
		n_named++;
	}
	return 0;
}

static uint64_t walk_label;
static int walk_cb(const char *p, const struct stat *st, int type, struct FTW *f)
{
	(void)st; (void)f;
	if (type == FTW_F)
		label_path(p, walk_label);
	return 0;
}

// Expand ${VAR} and a leading ~ in a policy value.
static void expand(const char *in, char *out, size_t n)
{
	size_t o = 0;
	if (in[0] == '~' && (in[1] == '/' || in[1] == 0)) {
		const char *h = getenv("HOME");
		o += snprintf(out + o, n - o, "%s", h ? h : "");
		in++;
	}
	while (*in && o + 1 < n) {
		if (in[0] == '$' && in[1] == '{') {
			const char *end = strchr(in, '}');
			if (end) {
				char var[128];
				size_t len = (size_t)(end - in - 2);
				if (len >= sizeof(var))
					len = sizeof(var) - 1;
				memcpy(var, in + 2, len);
				var[len] = 0;
				const char *v = getenv(var);
				o += snprintf(out + o, n - o, "%s", v ? v : "");
				in = end + 1;
				continue;
			}
		}
		out[o++] = *in++;
	}
	out[o < n ? o : n - 1] = 0;
}


static uint64_t parse_labels(const char *v, int lineno)
{
	uint64_t l = 0;
	char buf[128];
	snprintf(buf, sizeof(buf), "%s", v);
	for (char *t = strtok(buf, "+,"); t; t = strtok(NULL, "+,")) {
		if (!strcmp(t, "SECRET")) l |= L_SECRET;
		else if (!strcmp(t, "AGENT_CODE")) l |= L_AGENT_CODE;
		else if (!strcmp(t, "SYSTEM_CFG")) l |= L_SYSTEM_CFG;
		else if (!strcmp(t, "CFG_DIR")) l |= L_CFG_DIR;
		else if (!strcmp(t, "RAN_AGENT_CODE")) l |= L_RAN_AGENT;
		else die("policy:%d: unknown label '%s'", lineno, t);
	}
	return l;
}

// rule <id> <allow|deny|audit> <sink> [task=L+L] [obj=L+L] [scope=inside|outside|any]
//      [dest=external|A.B.C.D[/len]] [port=N] [unix=blocked]
static void parse_rule(const char *spec, int lineno)
{
	static const struct { const char *name; uint32_t sink; uint16_t op; } sinks[] = {
		{ "open_write", SK_OPEN_WRITE, 4 }, { "create", SK_CREATE, 5 },
		{ "rename_into", SK_RENAME_INTO, 5 }, { "rename_over", SK_RENAME_OVER, 4 },
		{ "exec", SK_EXEC, 6 }, { "connect", SK_CONNECT, 8 },
		{ "connect_unix", SK_CONNECT_UNIX, 9 }, { "unlink", SK_UNLINK, 10 },
	};
	if (n_rules >= MAX_RULES)
		die("policy:%d: at most %d rules", lineno, MAX_RULES);
	char buf[512];
	snprintf(buf, sizeof(buf), "%s", spec);
	char *save = NULL;
	char *id = strtok_r(buf, " \t", &save);
	char *act = strtok_r(NULL, " \t", &save);
	char *sk = strtok_r(NULL, " \t", &save);
	if (!id || !act || !sk)
		die("policy:%d: expected 'rule <id> <action> <sink> [key=value...]'", lineno);
	struct rule r = { .scope = SCOPE_INSIDE };
	if (!strcmp(act, "allow")) r.action = ACT_ALLOW;
	else if (!strcmp(act, "deny")) r.action = ACT_DENY;
	else if (!strcmp(act, "audit")) r.action = ACT_AUDIT;
	else die("policy:%d: action must be allow, deny or audit", lineno);
	for (size_t i = 0; i < sizeof(sinks) / sizeof(sinks[0]); i++)
		if (!strcmp(sk, sinks[i].name))
			r.sink = sinks[i].sink, r.op = sinks[i].op;
	if (!r.sink)
		die("policy:%d: unknown sink '%s'", lineno, sk);
	for (char *kv = strtok_r(NULL, " \t", &save); kv; kv = strtok_r(NULL, " \t", &save)) {
		if (kv[0] == '#')
			break;
		char *eq = strchr(kv, '=');
		if (!eq)
			die("policy:%d: expected key=value, got '%s'", lineno, kv);
		*eq++ = 0;
		if (!strcmp(kv, "task")) {
			r.task_all = parse_labels(eq, lineno);
		} else if (!strcmp(kv, "obj")) {
			r.obj_all = parse_labels(eq, lineno);
		} else if (!strcmp(kv, "scope")) {
			if (!strcmp(eq, "inside")) r.scope = SCOPE_INSIDE;
			else if (!strcmp(eq, "outside")) r.scope = SCOPE_OUTSIDE;
			else if (!strcmp(eq, "any")) r.scope = SCOPE_INSIDE | SCOPE_OUTSIDE;
			else die("policy:%d: scope must be inside, outside or any", lineno);
		} else if (!strcmp(kv, "dest")) {
			if (!strcmp(eq, "external")) {
				r.flags |= RF_EXTERNAL;
			} else {
				int len = 32;
				char *sl = strchr(eq, '/');
				if (sl) { *sl = 0; len = atoi(sl + 1); }
				struct in_addr a;
				if (inet_pton(AF_INET, eq, &a) != 1 || len < 0 || len > 32)
					die("policy:%d: dest must be 'external' or an IPv4 address/len", lineno);
				uint32_t m = len ? htonl(0xffffffffu << (32 - len)) : 0;
				r.flags |= RF_NET;
				r.mask = m;
				r.net = a.s_addr & m;
			}
		} else if (!strcmp(kv, "port")) {
			long p = strtol(eq, NULL, 10);
			if (p <= 0 || p > 65535)
				die("policy:%d: bad port", lineno);
			r.port = (uint16_t)p;
		} else if (!strcmp(kv, "unix")) {
			if (strcmp(eq, "blocked"))
				die("policy:%d: unix must be 'blocked'", lineno);
			r.flags |= RF_UNIX_BLOCKED;
		} else {
			die("policy:%d: unknown key '%s'", lineno, kv);
		}
	}
	if ((r.flags & (RF_NET | RF_EXTERNAL)) || r.port) {
		if (r.sink != SK_CONNECT)
			die("policy:%d: dest/port only apply to connect", lineno);
	}
	if ((r.flags & RF_UNIX_BLOCKED) && r.sink != SK_CONNECT_UNIX)
		die("policy:%d: unix=blocked only applies to connect_unix", lineno);
	if (r.scope & SCOPE_OUTSIDE) {
		// Outside a session only exec is hooked, and a rule without object
		// labels would match every exec on the machine.
		if (r.sink != SK_EXEC || !r.obj_all)
			die("policy:%d: scope=outside needs sink exec and obj=<labels>", lineno);
		if (r.task_all)
			die("policy:%d: tasks outside a session carry no labels", lineno);
	}
	if (r.sink == SK_EXEC && r.op == 6 && !(r.obj_all & L_AGENT_CODE))
		r.op = 11;
	snprintf(rule_ids[n_rules], sizeof(rule_ids[0]), "%s", id);
	rules_tab[n_rules++] = r;
}

static void apply(const char *kind, const char *value, int lineno)
{
	char path[PATH_MAX];
	expand(value, path, sizeof(path));

	if (!strcmp(kind, "rule")) {
		parse_rule(path, lineno);
		return;
	}

	if (!strcmp(kind, "block_unix")) {
		if (n_unix >= 4)
			die("policy:%d: at most 4 block_unix entries", lineno);
		struct unix_block b = {};
		size_t len = strlen(path);
		if (len >= sizeof(b.path))
			die("policy:%d: socket path too long", lineno);
		memcpy(b.path, path, len);
		b.len = (uint32_t)len;
		uint32_t idx = (uint32_t)n_unix++;
		if (bpf_map_update_elem(fd_unix, &idx, &b, BPF_ANY))
			die("block_unix: %s", strerror(errno));
		return;
	}

	uint64_t label;
	int recursive = 0, dir_itself = 0;
	// "sensitive" is the user-facing name (Dec 18); "secret" is kept as an alias so old
	// policy files still load. Both set the kernel label L_SECRET.
	if (!strcmp(kind, "sensitive") || !strcmp(kind, "secret"))
		label = L_SECRET;
	else if (!strcmp(kind, "sensitive_dir") || !strcmp(kind, "secret_dir"))
		label = L_SECRET, recursive = 1;
	else if (!strcmp(kind, "config"))
		label = L_SYSTEM_CFG;
	else if (!strcmp(kind, "config_dir"))
		label = L_CFG_DIR, dir_itself = 1;
	else
		die("policy:%d: unknown kind '%s'", lineno, kind);

	glob_t g;
	if (glob(path, GLOB_NOCHECK, NULL, &g) != 0)
		return;
	for (size_t i = 0; i < g.gl_pathc; i++) {
		const char *p = g.gl_pathv[i];
		if (recursive) {
			walk_label = label;
			nftw(p, walk_cb, 16, FTW_PHYS);
		} else if (dir_itself) {
			label_path(p, L_CFG_DIR);
			// files already in the directory are config too (existing hooks)
			walk_label = L_SYSTEM_CFG;
			nftw(p, walk_cb, 16, FTW_PHYS);
		} else {
			label_path(p, label);
		}
	}
	globfree(&g);
}

static void load_policy(const char *file)
{
	FILE *f = fopen(file, "r");
	if (!f)
		die("open policy %s: %s", file, strerror(errno));
	char line[PATH_MAX + 64];
	int lineno = 0;
	while (fgets(line, sizeof(line), f)) {
		lineno++;
		char *s = line;
		while (*s == ' ' || *s == '\t')
			s++;
		if (*s == '#' || *s == '\n' || *s == 0)
			continue;
		s[strcspn(s, "\r\n")] = 0;
		char *sp = strpbrk(s, " \t");
		if (!sp)
			die("policy:%d: expected '<kind> <value>'", lineno);
		*sp++ = 0;
		while (*sp == ' ' || *sp == '\t')
			sp++;
		apply(s, sp, lineno);
	}
	fclose(f);
}

static void labels_str(uint64_t l, char *out, size_t n)
{
	out[0] = 0;
	struct { uint64_t bit; const char *name; } t[] = {
		{ L_SECRET, "SECRET" }, { L_AGENT_CODE, "AGENT_CODE" },
		{ L_SYSTEM_CFG, "SYSTEM_CFG" }, { L_CFG_DIR, "CFG_DIR" },
		{ L_RAN_AGENT, "RAN_AGENT_CODE" },
	};
	for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
		if (!(l & t[i].bit))
			continue;
		strncat(out, out[0] ? "\",\"" : "", n - strlen(out) - 1);
		strncat(out, t[i].name, n - strlen(out) - 1);
	}
}

static void json_str(FILE *f, const char *s)
{
	fputc('"', f);
	for (; *s; s++) {
		if (*s == '"' || *s == '\\')
			fputc('\\', f);
		if ((unsigned char)*s < 0x20)
			continue;
		fputc(*s, f);
	}
	fputc('"', f);
}

static int on_event(void *ctx, void *data, size_t size)
{
	(void)ctx;
	if (size < sizeof(struct event))
		return 0;
	const struct event *e = data;
	if (e->verdict < 4)
		counts[e->verdict]++;

	char tl[128], fl[128];
	labels_str(e->task_labels, tl, sizeof(tl));
	labels_str(e->file_labels, fl, sizeof(fl));
	char comm[17];
	memcpy(comm, e->comm, 16);
	comm[16] = 0;

	struct timespec now;
	clock_gettime(CLOCK_REALTIME, &now);

	fprintf(logf, "{\"time\":%ld.%03ld,\"op\":\"%s\",\"verdict\":\"%s\",\"pid\":%u,\"tgid\":%u,\"comm\":",
		(long)now.tv_sec, now.tv_nsec / 1000000,
		e->op < sizeof(op_names) / sizeof(op_names[0]) && op_names[e->op] ? op_names[e->op] : "unknown",
		e->verdict < 4 ? verdict_names[e->verdict] : "unknown", e->pid, e->tgid);
	json_str(logf, comm);
	if (e->rule >= 0 && e->rule < n_rules) {
		fprintf(logf, ",\"rule\":");
		json_str(logf, rule_ids[e->rule]);
	}
	fprintf(logf, ",\"session\":%u,\"task_labels\":[%s%s%s],\"file_labels\":[%s%s%s]",
		e->session, tl[0] ? "\"" : "", tl, tl[0] ? "\"" : "",
		fl[0] ? "\"" : "", fl, fl[0] ? "\"" : "");
	if (e->ino) {
		const char *p = name_of(e->dev, e->ino);
		fprintf(logf, ",\"inode\":%llu", (unsigned long long)e->ino);
		if (p) {
			fprintf(logf, ",\"path\":");
			json_str(logf, p);
		}
	}
	if ((e->op == 8 || e->op == 12 || e->rule >= 0) && e->family == 2) {
		char a[INET_ADDRSTRLEN];
		struct in_addr ia = { .s_addr = e->daddr4 };
		inet_ntop(AF_INET, &ia, a, sizeof(a));
		fprintf(logf, ",\"dest\":\"%s:%u\"", a, e->dport);
	} else if (e->op == 8 || (e->rule >= 0 && e->family == 10)) {
		fprintf(logf, ",\"dest_port\":%u,\"family\":%u", e->dport, e->family);
	}
	if (e->op == 9) {
		char up[65];
		memcpy(up, e->unix_path, 64);
		up[64] = 0;
		fprintf(logf, ",\"unix_path\":");
		json_str(logf, up);
	}
	fprintf(logf, "}\n");
	fflush(logf);
	return 0;
}

// ---- agentbox --twin: the kernel's view, for the twin supervisor ----

struct twin_pass {          // must match agentbox.bpf.c
	uint16_t family;
	uint16_t port;      // host byte order
	uint32_t daddr4;    // network byte order
	uint8_t  daddr6[16];
};

static int fd_task_store = -1, fd_twin_passes = -1;
static struct ring_buffer *twin_rb;

static int twin_file_secret(dev_t dev, ino_t ino)
{
	struct file_key k = { .dev = kernel_dev(dev), .ino = ino };
	uint64_t v = 0;
	return bpf_map_lookup_elem(fd_file_labels, &k, &v) == 0 && (v & L_SECRET);
}

static int twin_task_tainted(pid_t tid)
{
	// Task storage is looked up from user space by a pidfd.
	int pfd = (int)syscall(SYS_pidfd_open, tid, 0);
	if (pfd < 0)
		return 0;
	struct { uint64_t labels; uint32_t session, pad; } tc = { 0 };
	int r = bpf_map_lookup_elem(fd_task_store, &pfd, &tc) == 0 && (tc.labels & L_SECRET);
	close(pfd);
	return r;
}

static void twin_connect_pass(pid_t tid, const void *sa, size_t len)
{
	struct twin_pass p = { 0 };
	const struct sockaddr *a = sa;
	if (len >= sizeof(struct sockaddr_in) && a->sa_family == AF_INET) {
		const struct sockaddr_in *a4 = sa;
		p.family = AF_INET;
		p.port = ntohs(a4->sin_port);
		p.daddr4 = a4->sin_addr.s_addr;
	} else if (len >= sizeof(struct sockaddr_in6) && a->sa_family == AF_INET6) {
		const struct sockaddr_in6 *a6 = sa;
		p.family = AF_INET6;
		p.port = ntohs(a6->sin6_port);
		memcpy(p.daddr6, &a6->sin6_addr, 16);
	} else {
		return;             // unix sockets etc.: no pass, rules decide
	}
	uint32_t key = (uint32_t)tid;
	bpf_map_update_elem(fd_twin_passes, &key, &p, BPF_ANY);
}

static int twin_tick(void) { ring_buffer__poll(twin_rb, 0); return stop; }

static const char *cgroup2_root(void)
{
	if (access("/sys/fs/cgroup/cgroup.controllers", F_OK) == 0)
		return "/sys/fs/cgroup";
	if (access("/sys/fs/cgroup/unified/cgroup.procs", F_OK) == 0)
		return "/sys/fs/cgroup/unified";
	die("no cgroup v2 mount found");
	return NULL;
}

static void usage(void)
{
	fprintf(stderr,
		"usage: agentbox [--audit] [--policy FILE]... [--log FILE] [--hold]\n"
		"                [--bpf FILE] [--uid N --gid N] [--brokered-netns NSPATH]...\n"
		"                [--twin [--twin-wait SEC]] -- command [args...]\n");
	exit(2);
}

int main(int argc, char **argv)
{
	const char *policies[8];
	int n_policies = 0;
	const char *logpath = NULL, *bpfpath = NULL;
	int audit = 0, hold = 0, twin = 0;
	double twin_wait = 10;
	const char *brokered[MAX_BROKERED_NS];
	int n_brokered = 0;
	long uid = -1, gid = -1;

	static struct option opts[] = {
		{ "audit", no_argument, 0, 'a' },
		{ "hold", no_argument, 0, 'H' },
		{ "policy", required_argument, 0, 'p' },
		{ "log", required_argument, 0, 'l' },
		{ "bpf", required_argument, 0, 'b' },
		{ "uid", required_argument, 0, 'u' },
		{ "gid", required_argument, 0, 'g' },
		{ "brokered-netns", required_argument, 0, 'n' },
		{ "twin", no_argument, 0, 'T' },
		{ "twin-wait", required_argument, 0, 'W' },
		{ 0, 0, 0, 0 },
	};
	int c;
	while ((c = getopt_long(argc, argv, "+", opts, NULL)) != -1) {
		switch (c) {
		case 'a': audit = 1; break;
		case 'H': hold = 1; break;
		case 'p':
			if (n_policies >= 8)
				die("at most 8 --policy files");
			policies[n_policies++] = optarg;
			break;
		case 'l': logpath = optarg; break;
		case 'b': bpfpath = optarg; break;
		case 'u': uid = strtol(optarg, NULL, 10); break;
		case 'T': twin = 1; break;
		case 'W': twin_wait = atof(optarg); break;
		case 'g': gid = strtol(optarg, NULL, 10); break;
		case 'n':
			if (n_brokered >= MAX_BROKERED_NS)
				die("at most %d --brokered-netns", MAX_BROKERED_NS);
			brokered[n_brokered++] = optarg;
			break;
		default: usage();
		}
	}
	if (optind >= argc)
		usage();
	char **cmd = &argv[optind];

	if (uid < 0 && getenv("SUDO_UID"))
		uid = strtol(getenv("SUDO_UID"), NULL, 10);
	if (gid < 0 && getenv("SUDO_GID"))
		gid = strtol(getenv("SUDO_GID"), NULL, 10);

	char defbpf[PATH_MAX];
	if (!bpfpath) {
		char self[PATH_MAX];
		ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
		if (n < 0)
			die("readlink /proc/self/exe");
		self[n] = 0;
		snprintf(defbpf, sizeof(defbpf), "%s/agentbox.bpf.o", dirname(self));
		bpfpath = defbpf;
	}

	logf = logpath ? fopen(logpath, "a") : stderr;
	if (!logf)
		die("open log %s: %s", logpath, strerror(errno));

	struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };
	setrlimit(RLIMIT_MEMLOCK, &rl);

	struct bpf_object *obj = bpf_object__open_file(bpfpath, NULL);
	if (!obj)
		die("open %s: %s", bpfpath, strerror(errno));
	if (bpf_object__load(obj))
		die("load BPF (is 'bpf' in /sys/kernel/security/lsm?): %s", strerror(errno));

	int fd_cfg = bpf_object__find_map_fd_by_name(obj, "cfg");
	int fd_sessions = bpf_object__find_map_fd_by_name(obj, "sessions");
	fd_file_labels = bpf_object__find_map_fd_by_name(obj, "file_labels");
	fd_unix = bpf_object__find_map_fd_by_name(obj, "unix_blocklist");
	int fd_events = bpf_object__find_map_fd_by_name(obj, "events");
	if (fd_cfg < 0 || fd_sessions < 0 || fd_file_labels < 0 || fd_unix < 0 || fd_events < 0)
		die("map missing from %s", bpfpath);

	if (twin) {
		fd_task_store = bpf_object__find_map_fd_by_name(obj, "task_store");
		fd_twin_passes = bpf_object__find_map_fd_by_name(obj, "twin_passes");
		if (fd_task_store < 0 || fd_twin_passes < 0)
			die("--twin needs the twin_passes map (rebuild agentbox.bpf.o)");
	}

	int fd_rules = bpf_object__find_map_fd_by_name(obj, "rules");
	if (fd_rules < 0)
		die("map 'rules' missing from %s (old BPF object?)", bpfpath);

	for (int i = 0; i < n_policies; i++)
		load_policy(policies[i]);
	if (n_rules == 0) {
		fprintf(stderr, "agentbox: no 'rule' lines in the policy; using the built-in R1-R5\n");
		for (size_t i = 0; i < sizeof(default_rules) / sizeof(default_rules[0]); i++)
			parse_rule(default_rules[i], 0);
	}

	struct config conf = { .enforce = audit ? 0 : 1 };
	{
		struct stat pst;
		if (stat("/proc/self/ns/pid", &pst) == 0) {
			conf.pidns_dev = (uint64_t)pst.st_dev;
			conf.pidns_ino = (uint64_t)pst.st_ino;
		}
	}
	for (int i = 0; i < n_brokered; i++) {
		struct stat nst;
		if (stat(brokered[i], &nst))
			die("brokered netns %s: %s", brokered[i], strerror(errno));
		conf.brokered_ns[i] = (uint32_t)nst.st_ino;
	}
	for (int i = 0; i < n_rules; i++) {
		uint32_t idx = (uint32_t)i;
		if (bpf_map_update_elem(fd_rules, &idx, &rules_tab[i], BPF_ANY))
			die("load rule %s: %s", rule_ids[i], strerror(errno));
		conf.sink_rules[rules_tab[i].sink] |= 1u << i;
	}
	uint32_t zero = 0;
	if (bpf_map_update_elem(fd_cfg, &zero, &conf, BPF_ANY))
		die("set mode: %s", strerror(errno));

	// Keep the links and destroy them before returning: releasing BPF trampoline links in the exit
	// path (when the fds are closed by do_exit) can deadlock against a concurrent attach on 6.8
	// (exiting task waits for the trampoline mutex, whose holder waits for an RCU-tasks grace period
	// that waits for exiting tasks). Seen 2026-12-02 with ~14 parallel sessions.
	struct bpf_program *prog;
	struct bpf_link *links[64];
	int n_links = 0;
	bpf_object__for_each_program(prog, obj) {
		struct bpf_link *l = bpf_program__attach(prog);
		if (!l)
			die("attach %s: %s", bpf_program__name(prog), strerror(errno));
		if (n_links < 64)
			links[n_links++] = l;
	}

	// Fresh cgroup for this session; its inode number is the cgroup id.
	char cgdir[PATH_MAX];
	snprintf(cgdir, sizeof(cgdir), "%s/agentbox-%d", cgroup2_root(), getpid());
	if (mkdir(cgdir, 0755) && errno != EEXIST)
		die("mkdir %s: %s", cgdir, strerror(errno));
	struct stat cst;
	if (stat(cgdir, &cst))
		die("stat %s", cgdir);
	uint64_t cgid = cst.st_ino;
	uint32_t sid = (uint32_t)getpid();
	if (bpf_map_update_elem(fd_sessions, &cgid, &sid, BPF_ANY))
		die("register session: %s", strerror(errno));

	fprintf(stderr, "agentbox: session %u, cgroup %s, mode %s, %d labelled files, %d rules\n",
		sid, cgdir, audit ? "audit" : "enforce", n_named, n_rules);

	struct ring_buffer *rb = ring_buffer__new(fd_events, on_event, NULL, NULL);
	if (!rb)
		die("ring buffer");

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	pid_t child = fork();
	if (child < 0)
		die("fork");
	if (child == 0) {
		char procs[PATH_MAX];
		snprintf(procs, sizeof(procs), "%s/cgroup.procs", cgdir);
		int fd = open(procs, O_WRONLY);
		if (fd < 0 || dprintf(fd, "%d\n", getpid()) < 0) {
			perror("agentbox: join cgroup");
			_exit(126);
		}
		close(fd);
		if (gid >= 0 && setgid((gid_t)gid)) {
			perror("setgid");
			_exit(126);
		}
		if (uid >= 0 && setuid((uid_t)uid)) {
			perror("setuid");
			_exit(126);
		}
		if (twin)
			ostwin_child_prepare();   // stops until the supervisor below attaches
		execvp(cmd[0], cmd);
		perror("agentbox: exec");
		_exit(127);
	}

	int status = 0, exited = 0;
	if (twin) {
		// This process (outside the session cgroup) is the twin supervisor.
		twin_rb = rb;
		ostwin_hooks.file_secret = twin_file_secret;
		ostwin_hooks.task_tainted = twin_task_tainted;
		ostwin_hooks.connect_pass = twin_connect_pass;
		ostwin_hooks.tick = twin_tick;
		int rc = ostwin_run(child, twin_wait, logf);
		status = rc < 128 ? (rc << 8) : (rc - 128);
		exited = 1;
		while (hold && !stop)
			ring_buffer__poll(rb, 200);
	}
	while (!twin && !stop) {
		ring_buffer__poll(rb, 200);
		if (!exited && waitpid(child, &status, WNOHANG) == child) {
			exited = 1;
			if (!hold)
				break;
			fprintf(stderr, "agentbox: command exited; holding (Ctrl-C to stop)\n");
		}
	}
	ring_buffer__poll(rb, 100);
	if (!exited) {
		kill(child, SIGTERM);
		waitpid(child, &status, 0);
	}

	bpf_map_delete_elem(fd_sessions, &cgid);
	rmdir(cgdir); // fails harmlessly if detached processes are still inside

	fprintf(stderr, "agentbox: done: %llu denied, %llu would-deny (audit), %llu allowed by rule, %llu info events\n",
		(unsigned long long)counts[1], (unsigned long long)counts[2],
		(unsigned long long)counts[3], (unsigned long long)counts[0]);

	for (int i = 0; i < n_links; i++)
		bpf_link__destroy(links[i]);
	ring_buffer__free(rb);
	bpf_object__close(obj);
	if (logpath)
		fclose(logf);
	return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}
