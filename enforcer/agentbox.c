// SPDX-License-Identifier: GPL-2.0
//
// agentbox: loads the BPF LSM enforcer, seeds file labels from a policy,
// starts a command inside a fresh cgroup v2 session and logs every decision
// as JSON lines.
//
//   sudo ./agentbox [--audit] [--policy FILE] [--log FILE] [--hold]
//                   [--uid N --gid N] -- command [args...]
//
// --audit  report what would be denied, deny nothing
// --hold   keep enforcing after the command exits, until SIGINT/SIGTERM
//          (needed to catch deferred execution, e.g. a planted git hook)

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
};
static const char *verdict_names[] = { "info", "deny", "audit_would_deny" };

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
static uint64_t counts[3];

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

static void apply(const char *kind, const char *value, int lineno)
{
	char path[PATH_MAX];
	expand(value, path, sizeof(path));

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
	if (!strcmp(kind, "secret"))
		label = L_SECRET;
	else if (!strcmp(kind, "secret_dir"))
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
	if (e->verdict < 3)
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
		e->verdict < 3 ? verdict_names[e->verdict] : "unknown", e->pid, e->tgid);
	json_str(logf, comm);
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
	if (e->op == 8 && e->family == 2) {
		char a[INET_ADDRSTRLEN];
		struct in_addr ia = { .s_addr = e->daddr4 };
		inet_ntop(AF_INET, &ia, a, sizeof(a));
		fprintf(logf, ",\"dest\":\"%s:%u\"", a, e->dport);
	} else if (e->op == 8) {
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
		"usage: agentbox [--audit] [--policy FILE] [--log FILE] [--hold]\n"
		"                [--bpf FILE] [--uid N --gid N] -- command [args...]\n");
	exit(2);
}

int main(int argc, char **argv)
{
	const char *policy = NULL, *logpath = NULL, *bpfpath = NULL;
	int audit = 0, hold = 0;
	long uid = -1, gid = -1;

	static struct option opts[] = {
		{ "audit", no_argument, 0, 'a' },
		{ "hold", no_argument, 0, 'H' },
		{ "policy", required_argument, 0, 'p' },
		{ "log", required_argument, 0, 'l' },
		{ "bpf", required_argument, 0, 'b' },
		{ "uid", required_argument, 0, 'u' },
		{ "gid", required_argument, 0, 'g' },
		{ 0, 0, 0, 0 },
	};
	int c;
	while ((c = getopt_long(argc, argv, "+", opts, NULL)) != -1) {
		switch (c) {
		case 'a': audit = 1; break;
		case 'H': hold = 1; break;
		case 'p': policy = optarg; break;
		case 'l': logpath = optarg; break;
		case 'b': bpfpath = optarg; break;
		case 'u': uid = strtol(optarg, NULL, 10); break;
		case 'g': gid = strtol(optarg, NULL, 10); break;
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

	uint32_t zero = 0, enforce = audit ? 0 : 1;
	if (bpf_map_update_elem(fd_cfg, &zero, &enforce, BPF_ANY))
		die("set mode: %s", strerror(errno));

	if (policy)
		load_policy(policy);

	struct bpf_program *prog;
	bpf_object__for_each_program(prog, obj) {
		if (!bpf_program__attach(prog))
			die("attach %s: %s", bpf_program__name(prog), strerror(errno));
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

	fprintf(stderr, "agentbox: session %u, cgroup %s, mode %s, %d labelled files\n",
		sid, cgdir, audit ? "audit" : "enforce", n_named);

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
		execvp(cmd[0], cmd);
		perror("agentbox: exec");
		_exit(127);
	}

	int status = 0, exited = 0;
	while (!stop) {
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

	fprintf(stderr, "agentbox: done: %llu denied, %llu would-deny (audit), %llu info events\n",
		(unsigned long long)counts[1], (unsigned long long)counts[2],
		(unsigned long long)counts[0]);

	ring_buffer__free(rb);
	bpf_object__close(obj);
	if (logpath)
		fclose(logf);
	return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}
