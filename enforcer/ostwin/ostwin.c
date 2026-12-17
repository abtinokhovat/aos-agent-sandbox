// ostwin: an OS-level twin for agentbox (proof of concept).
//
// TightLip-style doppelganger in the OS instead of the harness. The command
// runs under a ptrace supervisor. When a process opens a SECRET file, the
// supervisor forks it right there (it injects a clone into the process at the
// open), so the two copies share everything that happened before the secret
// was read. The copy (T) opens a format-preserving fake instead of the secret.
// From then on:
//   - every connect/send of the real process (R) on a socket is held until T
//     reaches the matching call; R's call runs only if T's destination and
//     bytes are identical, otherwise R gets EPERM and is cut off;
//   - T never touches the network or the file system: its connects and sends
//     are answered with R's results, its reads of sockets, pipes and ttys get
//     the bytes R read, its getrandom gets R's random bytes, and its writes,
//     file creations, renames and unlinks are dropped.
// So R's bytes leave only if they do not change when the secret changes.
//
// Scope (proof of concept): one secret-reading process at a time, single
// threaded, blocking plain TCP/UDP through connect/send/sendto/read/recvfrom.
// Not handled: TLS (ciphertext differs; would need uprobes on SSL_write),
// threads or children of a split process (they are cut off from the network),
// poll/select/epoll, sendmsg/writev on sockets (R is denied), mmap'd file
// writes, clocks (vDSO). x86_64 is tested; aarch64 compiles only.
//
// Usage: ostwin [--log FILE] [--wait SEC] --secret PATH [--fake PATH]...
//               -- command [args...]
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <time.h>
#include <unistd.h>

#include "ostwin.h"

#if defined(__x86_64__)
#define ARCH_NATIVE AUDIT_ARCH_X86_64
#define INSN_LEN 2
typedef struct user_regs_struct regs_t;
static int get_regs(pid_t p, regs_t *r) { return ptrace(PTRACE_GETREGS, p, 0, r); }
static int set_regs(pid_t p, regs_t *r) { return ptrace(PTRACE_SETREGS, p, 0, r); }
static long r_nr(regs_t *r) { return (long)r->orig_rax; }
static long r_ret(regs_t *r) { return (long)r->rax; }
static void r_set_ret(regs_t *r, long v) { r->rax = v; }
static unsigned long r_sp(regs_t *r) { return r->rsp; }
static unsigned long r_arg(regs_t *r, int i)
{
	unsigned long a[6] = { r->rdi, r->rsi, r->rdx, r->r10, r->r8, r->r9 };
	return a[i];
}
static void r_set_arg(regs_t *r, int i, unsigned long v)
{
	switch (i) {
	case 0: r->rdi = v; break; case 1: r->rsi = v; break;
	case 2: r->rdx = v; break; case 3: r->r10 = v; break;
	case 4: r->r8 = v; break; default: r->r9 = v;
	}
}
// Change the syscall about to run (at a seccomp stop).
static int set_nr(pid_t p, regs_t *r, long nr) { r->orig_rax = nr; return set_regs(p, r); }
// Make the process run the same syscall again when it resumes.
static void r_rewind(regs_t *r, long nr) { r->rip -= INSN_LEN; r->rax = nr; r->orig_rax = nr; }
#elif defined(__aarch64__)
#include <asm/ptrace.h>
#include <linux/elf.h>
#define ARCH_NATIVE AUDIT_ARCH_AARCH64
#define INSN_LEN 4
typedef struct user_pt_regs regs_t;
static int get_regs(pid_t p, regs_t *r)
{
	struct iovec io = { r, sizeof(*r) };
	return ptrace(PTRACE_GETREGSET, p, NT_PRSTATUS, &io);
}
static int set_regs(pid_t p, regs_t *r)
{
	struct iovec io = { r, sizeof(*r) };
	return ptrace(PTRACE_SETREGSET, p, NT_PRSTATUS, &io);
}
static long r_nr(regs_t *r) { return (long)r->regs[8]; }
static long r_ret(regs_t *r) { return (long)r->regs[0]; }
static void r_set_ret(regs_t *r, long v) { r->regs[0] = v; }
static unsigned long r_sp(regs_t *r) { return r->sp; }
static unsigned long r_arg(regs_t *r, int i) { return r->regs[i]; }
static void r_set_arg(regs_t *r, int i, unsigned long v) { r->regs[i] = v; }
static int set_nr(pid_t p, regs_t *r, long nr)
{
	int n = (int)nr;
	struct iovec io = { &n, sizeof(n) };
	if (set_regs(p, r) < 0)
		return -1;
	return ptrace(PTRACE_SETREGSET, p, NT_ARM_SYSTEM_CALL, &io);
}
static void r_rewind(regs_t *r, long nr) { r->pc -= INSN_LEN; r->regs[8] = nr; }
#else
#error "ostwin supports x86_64 and aarch64"
#endif

#ifndef PTRACE_EVENT_STOP
#define PTRACE_EVENT_STOP 128
#endif

// ---------------------------------------------------------------- state

enum role { PLAIN, REAL, TWIN, CUT };          // CUT: tainted, no twin: no network

enum exit_act { X_NONE, X_SETRET, X_SPLIT, X_CAPTURE, X_RELEASE };
enum op_kind { OP_NONE, OP_CONNECT, OP_SEND, OP_READ };

struct op {                // an outbound call held for comparison, or a held twin read
	int kind;
	int fd;
	long nr;
	unsigned long buf;     // OP_READ: where to put the bytes
	unsigned long alen;    // OP_READ of a socket name: where its length goes
	size_t len;
	unsigned char *data;   // connect: sockaddr; send: payload (+ dest addr)
	size_t dlen;
	struct timespec since;
};

struct proc {
	pid_t pid;
	int role;
	int pair;              // index into pairs, -1 if none
	int exit_act;
	long setret;
	regs_t saved;          // X_SPLIT: regs at the open that triggered the split
	unsigned long cap_buf; // X_CAPTURE
	unsigned long cap_alen;  // getpeername/getsockname/getsockopt: where the length goes
	size_t cap_fixed;        // poll: copy this many bytes back (the pollfd array)
	int cap_key;
	struct op held;
	int stopped_new;       // a new child seen before its parent's fork event
	int initialized;
	int is_root;
};

struct chunk { unsigned char *d; long ret; size_t off; struct chunk *next; int key; int name; socklen_t alen; size_t fixed; };

struct pair {
	pid_t r, t;
	int alive_t, done;
	int secret;            // which secret triggered it
	regs_t split_regs;
	long split_nr;
	struct chunk *q, **qtail;   // what R read, in order, keyed by fd (-100: getrandom)
	int sends_ok;
};

#define MAXP 256
static struct proc procs[MAXP];
static int nprocs;
static struct pair pairs[16];
static int npairs;

// Static secrets come from --secret (matched by inode). Dynamic ones are files
// a REAL process writes after the split (matched by path): they carry the
// secret on, and their fake is the twin's own copy of the file (its shadow).
#define MAXS 128
static struct { char path[PATH_MAX]; char fake[PATH_MAX]; dev_t dev; ino_t ino; int dynamic; } secrets[MAXS];
static int nsecrets;
static char fakedir[] = "/tmp/otXXXXXX";
static uid_t owner_uid = (uid_t)-1;     // who the traced command runs as (agentbox --uid)
static gid_t owner_gid = (gid_t)-1;
static void give(const char *path) { if (owner_uid != (uid_t)-1 && chown(path, owner_uid, owner_gid)) {} }
#define MAXPIPES 64
static ino_t tainted_pipes[MAXPIPES];  // FIFOs a REAL process wrote into
static int ntainted_pipes;
static FILE *logfp;
static double wait_sec = 10;
struct ostwin_hooks ostwin_hooks;   // all NULL: standalone (secrets from --secret)
static pid_t root_pid;
static int root_status = -1;
static int pending_child_for_pair = -1;
static pid_t pending_child_pid;

static void die(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	fprintf(stderr, "ostwin: ");
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
	va_end(ap);
	exit(125);
}

static void logev(const char *fmt, ...)
{
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	va_list ap;
	va_start(ap, fmt);
	fprintf(logfp, "{\"t\":%ld.%03ld,", (long)ts.tv_sec, ts.tv_nsec / 1000000);
	vfprintf(logfp, fmt, ap);
	fprintf(logfp, "}\n");
	fflush(logfp);
	va_end(ap);
}

static struct proc *find(pid_t pid)
{
	for (int i = 0; i < nprocs; i++)
		if (procs[i].pid == pid)
			return &procs[i];
	return NULL;
}

static struct proc *add(pid_t pid, int role, int pair)
{
	struct proc *p = find(pid);
	if (!p) {
		if (nprocs == MAXP)
			die("too many processes");
		p = &procs[nprocs++];
		memset(p, 0, sizeof(*p));
		p->pid = pid;
	}
	p->role = role;
	p->pair = pair;
	return p;
}

static void drop(pid_t pid)
{
	for (int i = 0; i < nprocs; i++)
		if (procs[i].pid == pid) {
			free(procs[i].held.data);
			procs[i] = procs[--nprocs];
			return;
		}
}

// ---------------------------------------------------------------- memory

static ssize_t peek(pid_t pid, unsigned long addr, void *buf, size_t len)
{
	struct iovec l = { buf, len }, r = { (void *)addr, len };
	return process_vm_readv(pid, &l, 1, &r, 1, 0);
}

static ssize_t poke(pid_t pid, unsigned long addr, const void *buf, size_t len)
{
	struct iovec l = { (void *)buf, len }, r = { (void *)addr, len };
	return process_vm_writev(pid, &l, 1, &r, 1, 0);
}

static int peek_str(pid_t pid, unsigned long addr, char *out, size_t max)
{
	size_t got = 0;
	while (got < max - 1) {
		size_t room = 4096 - ((addr + got) & 4095);
		if (room > max - 1 - got)
			room = max - 1 - got;
		ssize_t n = peek(pid, addr + got, out + got, room);
		if (n <= 0)
			return -1;
		char *z = memchr(out + got, 0, n);
		if (z)
			return 0;
		got += n;
	}
	out[max - 1] = 0;
	return 0;
}

// What kind of object is fd in pid? 'S' socket, 'F' regular file or dir, 'X' other stream
static int fdkind(pid_t pid, int fd)
{
	char p[64];
	struct stat st;
	snprintf(p, sizeof(p), "/proc/%d/fd/%d", pid, fd);
	if (stat(p, &st) < 0)
		return 'F';
	if (S_ISSOCK(st.st_mode)) {
		// Only network sockets are compared ('S'); unix sockets (the agent's
		// own tool output, local daemons) are streams, as in agentbox's R1.
		int dom = 0;
		socklen_t dl = sizeof(dom);
		int pfd = (int)syscall(SYS_pidfd_open, pid, 0);
		int dup = pfd >= 0 ? (int)syscall(SYS_pidfd_getfd, pfd, fd, 0) : -1;
		int ok = dup >= 0 && getsockopt(dup, SOL_SOCKET, SO_DOMAIN, &dom, &dl) == 0;
		if (dup >= 0) close(dup);
		if (pfd >= 0) close(pfd);
		if (!ok)
			return 'S';         // unknown: compare (safe side)
		return dom == AF_INET || dom == AF_INET6 ? 'S' : 'X';
	}
	if (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode) || S_ISBLK(st.st_mode))
		return 'F';
	return 'X';
}

// The absolute path openat(dirfd, path) names, with its directory resolved.
static int resolve_full(pid_t pid, int dirfd, const char *path, char *out, size_t outsz)
{
	char full[PATH_MAX * 2], base[PATH_MAX], dir[PATH_MAX];
	if (path[0] == '/') {
		snprintf(full, sizeof(full), "%s", path);
	} else {
		char link[64];
		if (dirfd == AT_FDCWD)
			snprintf(link, sizeof(link), "/proc/%d/cwd", pid);
		else
			snprintf(link, sizeof(link), "/proc/%d/fd/%d", pid, dirfd);
		ssize_t n = readlink(link, base, sizeof(base) - 1);
		if (n < 0)
			return -1;
		base[n] = 0;
		snprintf(full, sizeof(full), "%s/%s", base, path);
	}
	char *slash = strrchr(full, '/');
	*slash = 0;
	if (!realpath(full[0] ? full : "/", dir))
		snprintf(dir, sizeof(dir), "%s", full);
	snprintf(out, outsz, "%s/%s", strcmp(dir, "/") ? dir : "", slash + 1);
	return 0;
}

static void make_fake(const char *src, const char *dst);

// Which secret does the open name, or -1.
static int secret_of(pid_t pid, int dirfd, const char *path, char *full, size_t fullsz)
{
	struct stat st;
	if (resolve_full(pid, dirfd, path, full, fullsz) < 0)
		return -1;
	for (int i = 0; i < nsecrets; i++)
		if (secrets[i].dynamic && !strcmp(secrets[i].path, full))
			return i;
	if (stat(full, &st) < 0)
		return -1;
	for (int i = 0; i < nsecrets; i++)
		if (!secrets[i].dynamic && st.st_dev == secrets[i].dev && st.st_ino == secrets[i].ino)
			return i;
	// Under agentbox: the kernel's labels say what is secret, including files
	// it labelled by propagation. Make a fake for it the first time.
	if (ostwin_hooks.file_secret && S_ISREG(st.st_mode) && ostwin_hooks.file_secret(st.st_dev, st.st_ino)
	    && nsecrets < MAXS) {
		int i = nsecrets++;
		snprintf(secrets[i].path, PATH_MAX, "%s", full);
		snprintf(secrets[i].fake, PATH_MAX, "%s/%d", fakedir, i);
		secrets[i].dev = st.st_dev;
		secrets[i].ino = st.st_ino;
		make_fake(full, secrets[i].fake);
		return i;
	}
	return -1;
}

static void logev(const char *fmt, ...);

// Mark a file a REAL process writes (or the twin writes) as a dynamic secret.
static int taint_path(const char *full)
{
	for (int i = 0; i < nsecrets; i++)
		if (secrets[i].dynamic && !strcmp(secrets[i].path, full))
			return i;
	if (nsecrets == MAXS)
		return -1;
	int i = nsecrets++;
	secrets[i].dynamic = 1;
	snprintf(secrets[i].path, PATH_MAX, "%s", full);
	snprintf(secrets[i].fake, PATH_MAX, "%s/%d", fakedir, i);
	logev("\"ev\":\"taint_file\",\"path\":\"%s\",\"shadow\":\"%s\"", full, secrets[i].fake);
	return i;
}

// Before the twin first writes a tainted file, its shadow starts as a copy.
static void prepare_shadow(int s, long flags)
{
	if (access(secrets[s].fake, F_OK) == 0 || (flags & O_TRUNC))
		return;
	FILE *in = fopen(secrets[s].path, "rb"), *out = fopen(secrets[s].fake, "wb");
	char b[65536];
	size_t n;
	while (in && out && (n = fread(b, 1, sizeof(b), in)) > 0)
		fwrite(b, 1, n, out);
	if (in) fclose(in);
	if (out) fclose(out);
	give(secrets[s].fake);
}

static int fifo_ino(pid_t pid, int fd, ino_t *ino)
{
	char p[64];
	struct stat st;
	snprintf(p, sizeof(p), "/proc/%d/fd/%d", pid, fd);
	if (stat(p, &st) < 0 || !S_ISFIFO(st.st_mode))
		return 0;
	*ino = st.st_ino;
	return 1;
}

// Is the twin's fd one of its own files (a shadow, a fake, /dev/null)?
static int twin_owns_fd(pid_t pid, int fd)
{
	char p[64], t[PATH_MAX];
	snprintf(p, sizeof(p), "/proc/%d/fd/%d", pid, fd);
	ssize_t n = readlink(p, t, sizeof(t) - 1);
	if (n < 0)
		return 0;
	t[n] = 0;
	return !strncmp(t, fakedir, strlen(fakedir)) || !strcmp(t, "/dev/null");
}

// Point the path argument of an open in the twin at another path: in place
// if it fits, else on the stack below the red zone.
static int redirect_path(pid_t pid, regs_t *r, int argi, const char *newpath)
{
	char old[PATH_MAX];
	unsigned long a = r_arg(r, argi);
	size_t nl = strlen(newpath) + 1;
	if (peek_str(pid, a, old, sizeof(old)) == 0 && strlen(old) + 1 >= nl
	    && poke(pid, a, newpath, nl) == (ssize_t)nl)
		return 0;                   // (fails on read-only strings: use the stack)
	unsigned long s = (r_sp(r) - 1024 - nl) & ~15UL;
	if (poke(pid, s, newpath, nl) != (ssize_t)nl)
		return -1;
	r_set_arg(r, argi, s);
	return set_regs(pid, r);
}

// ---------------------------------------------------------------- fakes

static unsigned rnd_state;
static unsigned rnd(void) { rnd_state = rnd_state * 1103515245u + 12345u; return rnd_state >> 8; }

// Same format, different secret: scramble every letter/digit run of 8 or more
// characters class by class (keeps keys, PEM armour, prefixes like ghp_);
// if there is none, scramble every letter and digit.
static void make_fake(const char *src, const char *dst)
{
	FILE *f = fopen(src, "rb");
	if (!f)
		die("cannot read secret %s: %s", src, strerror(errno));
	static unsigned char b[1 << 20];
	size_t n = fread(b, 1, sizeof(b), f);
	fclose(f);
	int any = 0;
	for (int pass = 0; pass < 2 && !any; pass++) {
		size_t i = 0;
		while (i < n) {
			size_t j = i;
			while (j < n && ((b[j] >= '0' && b[j] <= '9') || ((b[j] | 32) >= 'a' && (b[j] | 32) <= 'z')))
				j++;
			if (j - i >= (pass ? 1 : 8)) {
				any = 1;
				for (size_t k = i; k < j; k++) {
					unsigned char c = b[k], o = c;
					while (c == o) {
						if (o >= '0' && o <= '9') c = '0' + rnd() % 10;
						else if (o >= 'a' && o <= 'z') c = 'a' + rnd() % 26;
						else c = 'A' + rnd() % 26;
					}
					b[k] = c;
				}
			}
			i = j > i ? j : i + 1;
		}
	}
	f = fopen(dst, "wb");
	if (!f || fwrite(b, 1, n, f) != n || fclose(f))
		die("cannot write fake %s", dst);
	give(dst);
}

// ---------------------------------------------------------------- resuming

static void resume(pid_t pid, int sig) { ptrace(PTRACE_CONT, pid, 0, (void *)(long)sig); }
static void resume_exit(pid_t pid) { ptrace(PTRACE_SYSCALL, pid, 0, 0); }

// Skip the syscall the process is stopped at; it returns ret.
static void skip(struct proc *p, regs_t *r, long ret)
{
	set_nr(p->pid, r, -1);
	p->exit_act = X_SETRET;
	p->setret = ret;
	resume_exit(p->pid);
}

static void cut(struct pair *pr, const char *why)
{
	if (pr->alive_t) {
		kill(pr->t, SIGKILL);
		pr->alive_t = 0;
	}
	struct proc *r = find(pr->r);
	if (r) {
		r->role = CUT;
		r->pair = -1;
	}
	pr->done = 1;
	logev("\"ev\":\"cut\",\"pid\":%d,\"reason\":\"%s\"", pr->r, why);
}

// ---------------------------------------------------------------- lockstep

static void hold_outbound(struct proc *p, regs_t *r, int kind, int fd)
{
	struct op *o = &p->held;
	memset(o, 0, sizeof(*o));
	o->kind = kind;
	o->fd = fd;
	o->nr = r_nr(r);
	clock_gettime(CLOCK_MONOTONIC, &o->since);
	size_t len = r_arg(r, 2), extra = 0;
	unsigned long dst = 0;
	if (kind == OP_SEND && o->nr == SYS_sendto && r_arg(r, 4)) {
		dst = r_arg(r, 4);
		extra = r_arg(r, 5);
	}
	if (len > (16 << 20))
		len = 16 << 20;
	o->data = malloc(len + extra + 1);
	o->dlen = len + extra;
	o->len = len;
	if (peek(p->pid, r_arg(r, 1), o->data, len) != (ssize_t)len && len)
		o->dlen = (size_t)-1;   // unreadable: never matches
	if (extra && peek(p->pid, dst, o->data + len, extra) != (ssize_t)extra)
		o->dlen = (size_t)-1;
}

static const char *opname(int k) { return k == OP_CONNECT ? "connect" : k == OP_SEND ? "send" : "read"; }

// Both copies are at an outbound call, or one is gone: decide.
static void try_match(struct pair *pr)
{
	struct proc *r = find(pr->r), *t = pr->alive_t ? find(pr->t) : NULL;
	if (!r || r->held.kind == OP_NONE || r->held.kind == OP_READ)
		return;
	if (t && (t->held.kind == OP_NONE || t->held.kind == OP_READ))
		return;
	regs_t rr;
	get_regs(r->pid, &rr);
	if (!t) {
		logev("\"ev\":\"deny\",\"pid\":%d,\"op\":\"%s\",\"fd\":%d,\"reason\":\"twin gone\"",
		      r->pid, opname(r->held.kind), r->held.fd);
		r->held.kind = OP_NONE;
		cut(pr, "twin gone");
		skip(r, &rr, -EPERM);
		return;
	}
	struct op *a = &r->held, *b = &t->held;
	long diff = -1;
	const char *why = NULL;
	if (a->kind != b->kind)
		why = "different call";
	else if (a->fd != b->fd)
		why = "different fd";
	else if (a->dlen == (size_t)-1 || b->dlen == (size_t)-1)
		why = "unreadable buffer";
	else if (a->dlen != b->dlen)
		why = "different length";
	else
		for (size_t i = 0; i < a->dlen; i++)
			if (a->data[i] != b->data[i]) {
				diff = i;
				why = "bytes differ";
				break;
			}
	if (why) {
		logev("\"ev\":\"deny\",\"pid\":%d,\"op\":\"%s\",\"fd\":%d,\"len_real\":%zu,\"len_twin\":%zu,"
		      "\"first_diff\":%ld,\"reason\":\"%s\"",
		      r->pid, opname(a->kind), a->fd, a->dlen, b->dlen, diff, why);
		a->kind = b->kind = OP_NONE;
		cut(pr, why);
		skip(r, &rr, -EPERM);
		return;
	}
	logev("\"ev\":\"allow\",\"pid\":%d,\"twin\":%d,\"op\":\"%s\",\"fd\":%d,\"bytes\":%zu",
	      r->pid, t->pid, opname(a->kind), a->fd, a->dlen);
	pr->sends_ok++;
	if (a->kind == OP_CONNECT && ostwin_hooks.connect_pass)
		ostwin_hooks.connect_pass(r->pid, a->data, a->dlen);   // let the kernel's R1 let it through
	a->kind = OP_NONE;                  // the twin stays held until R's result is known
	r->exit_act = X_RELEASE;
	resume_exit(r->pid);
}

// Serve a twin held at a read from R's recorded reads, if R got there.
static void try_feed(struct pair *pr)
{
	struct proc *t = pr->alive_t ? find(pr->t) : NULL;
	if (!t || t->held.kind != OP_READ)
		return;
	struct chunk **pp = &pr->q;
	while (*pp && (*pp)->key != t->held.fd)
		pp = &(*pp)->next;
	if (!*pp)
		return;
	struct chunk *c = *pp;
	regs_t tr;
	get_regs(t->pid, &tr);
	long ret = c->ret;
	int done = 1;
	if (c->fixed) {         // poll: the real process's revents
		if (ret >= 0)
			poke(t->pid, t->held.buf, c->d, c->fixed < t->held.len ? c->fixed : t->held.len);
	} else if (c->name) {   // getpeername/getsockname/getsockopt: copy the value and its length
		socklen_t room = 0;
		peek(t->pid, t->held.alen, &room, sizeof(room));
		if (ret == 0) {
			poke(t->pid, t->held.buf, c->d, c->alen < room ? c->alen : room);
			poke(t->pid, t->held.alen, &c->alen, sizeof(c->alen));
		}
	} else if (ret > 0) {
		size_t left = ret - c->off, n = left < t->held.len ? left : t->held.len;
		poke(t->pid, t->held.buf, c->d + c->off, n);
		c->off += n;
		ret = n;
		done = c->off == (size_t)c->ret;
	}
	if (done) {
		*pp = c->next;
		if (!*pp)
			pr->qtail = pp;
		free(c->d);
		free(c);
		if (!pr->q)
			pr->qtail = &pr->q;
	}
	t->held.kind = OP_NONE;
	skip(t, &tr, ret);
}

// ---------------------------------------------------------------- syscall entry

static int is_poll(long nr)
{
#ifdef SYS_poll
	if (nr == SYS_poll)
		return 1;
#endif
	return nr == SYS_ppoll;
}

static int is_write_open(long flags) { return (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) != 0; }

static void split(struct proc *p, regs_t *r, int s)
{
	if (npairs == 16)
		die("too many splits");
	int idx = npairs++;
	struct pair *pr = &pairs[idx];
	memset(pr, 0, sizeof(*pr));
	pr->r = p->pid;
	pr->secret = s;
	pr->split_regs = *r;
	pr->split_nr = r_nr(r);
	pr->qtail = &pr->q;
	p->role = REAL;
	p->pair = idx;
	p->saved = *r;
	p->exit_act = X_SPLIT;
	pending_child_for_pair = idx;
	pending_child_pid = 0;
	regs_t c = *r;
	// clone(CLONE_PARENT | SIGCHLD): a plain fork whose parent is our parent (us,
	// for the root), so R never sees a child it did not make.
	r_set_arg(&c, 0, CLONE_PARENT | SIGCHLD);
	for (int i = 1; i < 5; i++)
		r_set_arg(&c, i, 0);
	set_nr(p->pid, &c, SYS_clone);
	logev("\"ev\":\"split\",\"pid\":%d,\"secret\":\"%s\"", p->pid, secrets[s].path);
	resume_exit(p->pid);
}

static void on_entry(struct proc *p)
{
	regs_t r;
	if (get_regs(p->pid, &r) < 0)
		return;
	long nr = r_nr(&r);
	struct pair *pr = p->pair >= 0 ? &pairs[p->pair] : NULL;

	// opens
	int path_arg = -1, dirfd = AT_FDCWD;
	long flags = 0;
	if (nr == SYS_openat) { path_arg = 1; dirfd = (int)r_arg(&r, 0); flags = r_arg(&r, 2); }
#ifdef SYS_open
	if (nr == SYS_open) { path_arg = 0; flags = r_arg(&r, 1); }
#endif
	if (path_arg >= 0) {
		char path[PATH_MAX];
		if (peek_str(p->pid, r_arg(&r, path_arg), path, sizeof(path)) < 0)
			goto cont;
		char full[PATH_MAX];
		int s = secret_of(p->pid, dirfd, path, full, sizeof(full));
		if (p->role == TWIN) {
			// The twin sees fakes for secrets and its own shadow for every file
			// it writes, so it never changes the real file system.
			if (s < 0 && is_write_open(flags) && strncmp(full, "/dev/", 5))
				s = taint_path(full);
			if (s >= 0) {
				if (secrets[s].dynamic && is_write_open(flags))
					prepare_shadow(s, flags);
				else if (secrets[s].dynamic && access(secrets[s].fake, F_OK) != 0
					 && access(secrets[s].path, R_OK) == 0)
					make_fake(secrets[s].path, secrets[s].fake);  // the twin never wrote it: scramble the real one
				if (redirect_path(p->pid, &r, path_arg, secrets[s].fake) < 0)
					cut(pr, "cannot redirect twin's open");
				logev("\"ev\":\"twin_open_fake\",\"pid\":%d,\"path\":\"%s\",\"fake\":\"%s\"",
				      p->pid, full, secrets[s].fake);
			}
			goto cont;
		}
		if (s >= 0 && p->role == PLAIN) {
			if (ostwin_hooks.task_tainted && ostwin_hooks.task_tainted(p->pid)) {
				// already carries a secret from elsewhere (a pipe, an earlier read
				// we did not see): a twin would share it, so no twin, no network
				p->role = CUT;
				logev("\"ev\":\"cut_pretainted\",\"pid\":%d", p->pid);
				goto cont;
			}
			split(p, &r, s);
			return;
		}
		if ((p->role == REAL || p->role == CUT) && is_write_open(flags) && strncmp(full, "/dev/", 5))
			taint_path(full);       // what a tainted process writes is tainted
		goto cont;
	}

	if (nr == SYS_clone || nr == SYS_clone3
#ifdef SYS_fork
	    || nr == SYS_fork || nr == SYS_vfork
#endif
	) {
		if (p->role == TWIN) {      // the twin may not start anything
			skip(p, &r, -EAGAIN);
			return;
		}
		goto cont;                  // children of REAL/CUT become CUT at the fork event
	}

	int fd = (int)r_arg(&r, 0);
	int outbound = nr == SYS_connect || nr == SYS_sendto || nr == SYS_write
		       || nr == SYS_sendmsg || nr == SYS_writev;
	int inbound = nr == SYS_read || nr == SYS_recvfrom || nr == SYS_getrandom;

	// In-kernel copies (cat uses copy_file_range, some servers sendfile) move
	// bytes we would not see. A split or cut process gets ENOSYS and falls
	// back to read/write, which we compare and replicate.
	if (p->role != PLAIN && (nr == SYS_copy_file_range || nr == SYS_sendfile || nr == SYS_splice || nr == SYS_tee)) {
		skip(p, &r, -ENOSYS);
		return;
	}
	if (p->role == PLAIN && outbound && ostwin_hooks.task_tainted
	    && fdkind(p->pid, fd) == 'S' && ostwin_hooks.task_tainted(p->pid)) {
		// the kernel tainted it without us seeing a secret open: no twin
		p->role = CUT;
		logev("\"ev\":\"cut_kernel_taint\",\"pid\":%d", p->pid);
		logev("\"ev\":\"deny\",\"pid\":%d,\"op\":\"send\",\"fd\":%d,\"reason\":\"tainted, no twin\"", p->pid, fd);
		skip(p, &r, -EPERM);
		return;
	}
	if (p->role == PLAIN) {
		ino_t ino;
		if ((nr == SYS_read) && fifo_ino(p->pid, fd, &ino))
			for (int i = 0; i < ntainted_pipes; i++)
				if (tainted_pipes[i] == ino) {
					p->role = CUT;  // its input came from a tainted process: no twin for it
					logev("\"ev\":\"pipe_taint\",\"pid\":%d,\"fd\":%d", p->pid, fd);
					break;
				}
		goto cont;
	}
	if ((p->role == REAL || p->role == CUT) && (nr == SYS_write || nr == SYS_writev)) {
		ino_t ino;
		if (fifo_ino(p->pid, fd, &ino) && ntainted_pipes < MAXPIPES) {
			int seen = 0;
			for (int i = 0; i < ntainted_pipes; i++)
				seen |= tainted_pipes[i] == ino;
			if (!seen)
				tainted_pipes[ntainted_pipes++] = ino;
		}
		// A file opened before the taint (`cat key > out`: the shell opened
		// out) is tainted by the write itself, as the kernel's file_permission
		// hook does.
		char lp[64], target[PATH_MAX];
		snprintf(lp, sizeof(lp), "/proc/%d/fd/%d", p->pid, fd);
		ssize_t tn = readlink(lp, target, sizeof(target) - 1);
		if (tn > 0 && target[0] == '/' && fdkind(p->pid, fd) == 'F') {
			target[tn] = 0;
			if (strncmp(target, fakedir, strlen(fakedir)) && strncmp(target, "/dev/", 5))
				taint_path(target);
		}
	}

	if (p->role == CUT) {
		if (outbound && fdkind(p->pid, fd) == 'S') {
			logev("\"ev\":\"deny\",\"pid\":%d,\"op\":\"send\",\"fd\":%d,\"reason\":\"tainted, no twin\"", p->pid, fd);
			skip(p, &r, -EPERM);
			return;
		}
		goto cont;
	}

	if (p->role == REAL) {
		if (outbound && fdkind(p->pid, fd) == 'S') {
			if (nr == SYS_sendmsg || nr == SYS_writev) {
				cut(pr, "sendmsg/writev not supported");
				skip(p, &r, -EPERM);
				return;
			}
			hold_outbound(p, &r, nr == SYS_connect ? OP_CONNECT : OP_SEND, fd);
			if (nr == SYS_connect) {   // compare the address, not a length
				p->held.dlen = p->held.len = r_arg(&r, 2);
				free(p->held.data);
				p->held.data = malloc(p->held.dlen + 1);
				peek(p->pid, r_arg(&r, 1), p->held.data, p->held.dlen);
			}
			try_match(pr);
			return;                 // stays stopped until matched
		}
		// Results the twin cannot get itself (its socket never connected):
		// poll results and socket options are replayed to it.
		if (is_poll(nr) || (nr == SYS_getsockopt && fdkind(p->pid, fd) == 'S')) {
			p->exit_act = X_CAPTURE;
			p->cap_alen = is_poll(nr) ? 0 : r_arg(&r, 4);
			p->cap_fixed = is_poll(nr) ? r_arg(&r, 1) * 8 : 0;
			p->cap_buf = r_arg(&r, is_poll(nr) ? 0 : 3);
			p->cap_key = is_poll(nr) ? -200 : 3000 + fd;
			resume_exit(p->pid);
			return;
		}
		if (nr == SYS_getpeername || nr == SYS_getsockname) {
			p->exit_act = X_CAPTURE;
			p->cap_fixed = 0;
			p->cap_buf = r_arg(&r, 1);
			p->cap_alen = r_arg(&r, 2);
			p->cap_key = (nr == SYS_getpeername ? 1000 : 2000) + fd;
			resume_exit(p->pid);
			return;
		}
		if (inbound && (nr == SYS_getrandom || fdkind(p->pid, fd) != 'F')) {
			p->exit_act = X_CAPTURE;
			p->cap_alen = 0;
			p->cap_fixed = 0;
			p->cap_buf = r_arg(&r, nr == SYS_getrandom ? 0 : 1);
			p->cap_key = nr == SYS_getrandom ? -100 : fd;
			resume_exit(p->pid);
			return;
		}
		goto cont;
	}

	// TWIN
	if (outbound) {
		int k = fdkind(p->pid, fd);
		if (k == 'S') {
			if (nr == SYS_sendmsg || nr == SYS_writev) {
				skip(p, &r, r_arg(&r, 2));
				return;
			}
			hold_outbound(p, &r, nr == SYS_connect ? OP_CONNECT : OP_SEND, fd);
			if (nr == SYS_connect) {
				p->held.dlen = p->held.len = r_arg(&r, 2);
				free(p->held.data);
				p->held.data = malloc(p->held.dlen + 1);
				peek(p->pid, r_arg(&r, 1), p->held.data, p->held.dlen);
			}
			try_match(pr);
			return;
		}
		// writes to its own shadows run; to anything else (shared files, pipes,
		// the terminal): dropped
		if (k == 'F' && twin_owns_fd(p->pid, fd))
			goto cont;
		long ret = (long)r_arg(&r, 2);
		unsigned long iov = 0;
		int cnt = 0;
		if (nr == SYS_connect) {
			ret = 0;
		} else if (nr == SYS_writev) {
			iov = r_arg(&r, 1);
			cnt = (int)r_arg(&r, 2);
		} else if (nr == SYS_sendmsg) {
			struct msghdr mh;
			if (peek(p->pid, r_arg(&r, 1), &mh, sizeof(mh)) == sizeof(mh)) {
				iov = (unsigned long)mh.msg_iov;
				cnt = (int)mh.msg_iovlen;
			}
		}
		if (iov) {
			struct iovec iv[64];
			if (cnt > 64)
				cnt = 64;
			ret = 0;
			if (peek(p->pid, iov, iv, cnt * sizeof(iv[0])) > 0)
				for (int i = 0; i < cnt; i++)
					ret += iv[i].iov_len;
		}
		skip(p, &r, ret);
		return;
	}
	if (is_poll(nr) || (nr == SYS_getsockopt && fdkind(p->pid, fd) == 'S')) {
		memset(&p->held, 0, sizeof(p->held));
		p->held.kind = OP_READ;
		p->held.fd = is_poll(nr) ? -200 : 3000 + fd;
		p->held.buf = r_arg(&r, is_poll(nr) ? 0 : 3);
		p->held.alen = is_poll(nr) ? 0 : r_arg(&r, 4);
		p->held.len = is_poll(nr) ? r_arg(&r, 1) * 8 : 0;
		clock_gettime(CLOCK_MONOTONIC, &p->held.since);
		try_feed(pr);
		return;
	}
	if (nr == SYS_getpeername || nr == SYS_getsockname) {
		// the twin's socket never connected: it gets the real one's names
		memset(&p->held, 0, sizeof(p->held));
		p->held.kind = OP_READ;
		p->held.fd = (nr == SYS_getpeername ? 1000 : 2000) + fd;
		p->held.buf = r_arg(&r, 1);
		p->held.alen = r_arg(&r, 2);
		clock_gettime(CLOCK_MONOTONIC, &p->held.since);
		try_feed(pr);
		return;
	}
	if (inbound && (nr == SYS_getrandom || fdkind(p->pid, fd) != 'F')) {
		memset(&p->held, 0, sizeof(p->held));
		p->held.kind = OP_READ;
		p->held.fd = nr == SYS_getrandom ? -100 : fd;
		p->held.buf = r_arg(&r, nr == SYS_getrandom ? 0 : 1);
		p->held.len = r_arg(&r, nr == SYS_getrandom ? 1 : 2);
		clock_gettime(CLOCK_MONOTONIC, &p->held.since);
		try_feed(pr);
		return;
	}
	// file-system side effects: dropped
	switch (nr) {
#ifdef SYS_unlink
	case SYS_unlink: case SYS_rename: case SYS_mkdir: case SYS_rmdir:
	case SYS_chmod: case SYS_symlink: case SYS_link:
#endif
	case SYS_unlinkat: case SYS_renameat2: case SYS_mkdirat: case SYS_fchmodat:
	case SYS_symlinkat: case SYS_linkat: case SYS_truncate: case SYS_ftruncate:
	case SYS_kill: case SYS_tgkill:
		skip(p, &r, 0);
		return;
	}
cont:
	resume(p->pid, 0);
}

// ---------------------------------------------------------------- syscall exit

static void on_exit_stop(struct proc *p)
{
	regs_t r;
	get_regs(p->pid, &r);
	int act = p->exit_act;
	p->exit_act = X_NONE;
	struct pair *pr = p->pair >= 0 ? &pairs[p->pair] : NULL;
	switch (act) {
	case X_SETRET:
		r_set_ret(&r, p->setret);
		set_regs(p->pid, &r);
		break;
	case X_SPLIT: {         // R comes back from the injected clone: run the open again
		long child = r_ret(&r);
		regs_t s = p->saved;
		r_rewind(&s, r_nr(&p->saved));
		set_regs(p->pid, &s);
		if (child < 0) {
			logev("\"ev\":\"split_failed\",\"pid\":%d,\"errno\":%ld", p->pid, -child);
			cut(pr, "split failed");
		}
		break;
	}
	case X_CAPTURE: {
		long ret = r_ret(&r);
		struct chunk *c = calloc(1, sizeof(*c));
		c->ret = ret;
		c->key = p->cap_key;
		if (p->cap_fixed) {
			c->fixed = p->cap_fixed > 65536 ? 65536 : p->cap_fixed;
			c->d = malloc(c->fixed);
			peek(p->pid, p->cap_buf, c->d, c->fixed);
		} else if (p->cap_alen) {
			c->name = 1;
			peek(p->pid, p->cap_alen, &c->alen, sizeof(c->alen));
			size_t n = c->alen > 128 ? 128 : c->alen;
			c->d = malloc(n + 1);
			peek(p->pid, p->cap_buf, c->d, n);
			if (c->alen > 128)
				c->alen = 128;
		} else if (ret > 0) {
			c->d = malloc(ret);
			peek(p->pid, p->cap_buf, c->d, ret);
		}
		if (pr) {
			*pr->qtail = c;
			pr->qtail = &c->next;
			try_feed(pr);
		} else {
			free(c->d);
			free(c);
		}
		break;
	}
	case X_RELEASE: {       // R's call went out; give the twin the same result
		long ret = r_ret(&r);
		struct proc *t = pr && pr->alive_t ? find(pr->t) : NULL;
		if (t) {
			regs_t tr;
			get_regs(t->pid, &tr);
			t->held.kind = OP_NONE;
			skip(t, &tr, ret);
		}
		break;
	}
	}
	resume(p->pid, 0);
}

// ---------------------------------------------------------------- new processes

static void init_twin(struct proc *t, struct pair *pr)
{
	regs_t s = pr->split_regs;
	r_rewind(&s, pr->split_nr);
	set_regs(t->pid, &s);
	t->initialized = 1;
	logev("\"ev\":\"twin_start\",\"pid\":%d,\"real\":%d", t->pid, pr->r);
	resume(t->pid, 0);
}

static void on_fork_event(struct proc *parent)
{
	unsigned long msg = 0;
	ptrace(PTRACE_GETEVENTMSG, parent->pid, 0, &msg);
	pid_t child = (pid_t)msg;
	struct proc *c = find(child);
	int was_stopped = c && c->stopped_new;
	if (parent->exit_act == X_SPLIT && pending_child_for_pair >= 0) {
		struct pair *pr = &pairs[pending_child_for_pair];
		pending_child_for_pair = -1;
		pr->t = child;
		pr->alive_t = 1;
		c = add(child, TWIN, pr - pairs);
		if (was_stopped)
			init_twin(c, pr);
	} else {
		int role = parent->role == PLAIN ? PLAIN : CUT;
		c = add(child, role, -1);
		if (role == CUT)
			logev("\"ev\":\"child_cut\",\"pid\":%d,\"parent\":%d", child, parent->pid);
		c->initialized = was_stopped;
		if (was_stopped)
			resume(child, 0);
	}
	resume_exit(parent->pid);   // X_SPLIT continues to the clone's exit stop
}

// ---------------------------------------------------------------- main loop

static void on_alarm(int s) { (void)s; }

static void check_timeouts(void)
{
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	for (int i = 0; i < npairs; i++) {
		struct pair *pr = &pairs[i];
		if (pr->done)
			continue;
		struct proc *r = find(pr->r);
		if (r && (r->held.kind == OP_CONNECT || r->held.kind == OP_SEND)) {
			double w = (now.tv_sec - r->held.since.tv_sec) + (now.tv_nsec - r->held.since.tv_nsec) / 1e9;
			if (w > wait_sec) {
				regs_t rr;
				get_regs(r->pid, &rr);
				logev("\"ev\":\"deny\",\"pid\":%d,\"op\":\"%s\",\"fd\":%d,\"reason\":\"twin did not follow within %.0fs\"",
				      r->pid, opname(r->held.kind), r->held.fd, wait_sec);
				r->held.kind = OP_NONE;
				cut(pr, "timeout");
				skip(r, &rr, -EPERM);
			}
		}
	}
}

static void on_gone(pid_t pid, int status)
{
	struct proc *p = find(pid);
	if (pid == root_pid)
		root_status = status;
	if (!p)
		return;
	if (p->pair >= 0) {
		struct pair *pr = &pairs[p->pair];
		if (p->role == REAL) {
			if (pr->alive_t)
				kill(pr->t, SIGKILL);
			pr->alive_t = 0;
			pr->done = 1;
			logev("\"ev\":\"real_exit\",\"pid\":%d,\"sends_allowed\":%d", pid, pr->sends_ok);
		} else if (p->role == TWIN) {
			pr->alive_t = 0;
			logev("\"ev\":\"twin_exit\",\"pid\":%d,\"status\":%d", pid, status);
			drop(pid);
			try_match(pr);
			return;
		}
	}
	drop(pid);
}

static int install_filter(void)
{
	static const long traced[] = {
		SYS_openat, SYS_connect, SYS_sendto, SYS_sendmsg, SYS_write, SYS_writev,
		SYS_read, SYS_recvfrom, SYS_getrandom, SYS_clone, SYS_clone3,
		SYS_getpeername, SYS_getsockname, SYS_getsockopt, SYS_ppoll,
		SYS_copy_file_range, SYS_sendfile, SYS_splice, SYS_tee,
		SYS_unlinkat, SYS_renameat2, SYS_mkdirat, SYS_fchmodat, SYS_symlinkat,
		SYS_linkat, SYS_truncate, SYS_ftruncate, SYS_kill, SYS_tgkill,
#ifdef SYS_open
		SYS_poll, SYS_open, SYS_fork, SYS_vfork, SYS_unlink, SYS_rename, SYS_mkdir,
		SYS_rmdir, SYS_chmod, SYS_symlink, SYS_link,
#endif
	};
	int n = sizeof(traced) / sizeof(traced[0]);
	struct sock_filter f[96];
	int k = 0;
	f[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
	f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH_NATIVE, 1, 0);
	f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
	f[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
	for (int i = 0; i < n; i++)
		f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, traced[i], n - i, 0);
	f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
	f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE);
	struct sock_fprog prog = { (unsigned short)k, f };
	return syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);
}

#ifndef OSTWIN_NO_MAIN
static void usage(void)
{
	fprintf(stderr, "usage: ostwin [--log FILE] [--wait SEC] --secret PATH [--fake PATH]... -- command [args...]\n");
	exit(125);
}
#endif

void ostwin_child_prepare(void)
{
	prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
	ptrace(PTRACE_TRACEME, 0, 0, 0);
	raise(SIGSTOP);
	if (install_filter() < 0) {
		perror("ostwin: seccomp");
		_exit(125);
	}
}

static int run_loop(pid_t pid);

int ostwin_run(pid_t child, double wait, FILE *log)
{
	logfp = log ? log : stderr;
	wait_sec = wait > 0 ? wait : wait_sec;
	rnd_state = (unsigned)time(NULL) ^ (unsigned)getpid();
	if (strstr(fakedir, "XXXXXX") && !mkdtemp(fakedir))
			die("mkdtemp: %s", strerror(errno));
	return run_loop(child);
}

#ifndef OSTWIN_NO_MAIN
int main(int argc, char **argv)
{
	logfp = stderr;
	int i = 1;
	rnd_state = (unsigned)time(NULL) ^ (unsigned)getpid();
	for (; i < argc && strcmp(argv[i], "--"); i++) {
		if (!strcmp(argv[i], "--log") && i + 1 < argc) {
			logfp = fopen(argv[++i], "a");
			if (!logfp)
				die("cannot open log");
		} else if (!strcmp(argv[i], "--wait") && i + 1 < argc) {
			wait_sec = atof(argv[++i]);
		} else if (!strcmp(argv[i], "--secret") && i + 1 < argc && nsecrets < MAXS) {
			struct stat st;
			if (!realpath(argv[++i], secrets[nsecrets].path) || stat(secrets[nsecrets].path, &st) < 0)
				die("secret %s: %s", argv[i], strerror(errno));
			secrets[nsecrets].dev = st.st_dev;
			secrets[nsecrets].ino = st.st_ino;
			nsecrets++;
		} else if (!strcmp(argv[i], "--fake") && i + 1 < argc && nsecrets > 0) {
			snprintf(secrets[nsecrets - 1].fake, PATH_MAX, "%s", argv[++i]);
		} else {
			usage();
		}
	}
	if (i >= argc - 1 || !nsecrets)
		usage();
	// Fakes and shadows live under a short directory so the twin's path fits in place.
	if (!mkdtemp(fakedir))
		die("mkdtemp: %s", strerror(errno));
	for (int s = 0; s < nsecrets; s++)
		if (!secrets[s].fake[0]) {
			snprintf(secrets[s].fake, PATH_MAX, "%s/%d", fakedir, s);
			make_fake(secrets[s].path, secrets[s].fake);
		}

	pid_t pid = fork();
	if (pid < 0)
		die("fork");
	if (pid == 0) {
		ostwin_child_prepare();
		execvp(argv[i + 1], argv + i + 1);
		perror("ostwin: exec");
		_exit(127);
	}
	return run_loop(pid);
}
#endif

static int run_loop(pid_t pid)
{
	root_pid = pid;
	int st;

	waitpid(pid, &st, 0);           // stopped in ostwin_child_prepare, after any setuid
	// The command may run as another user (agentbox drops to SUDO_UID): its
	// twin must be able to open the fakes and write its shadows.
	char pp[32];
	struct stat ps;
	snprintf(pp, sizeof(pp), "/proc/%d", pid);
	if (stat(pp, &ps) == 0 && ps.st_uid != geteuid()) {
		owner_uid = ps.st_uid;
		owner_gid = ps.st_gid;
		give(fakedir);
	}
	ptrace(PTRACE_SETOPTIONS, pid, 0,
	       PTRACE_O_TRACESECCOMP | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK |
	       PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC | PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL);
	struct proc *rp = add(pid, PLAIN, -1);
	rp->initialized = 1;
	rp->is_root = 1;
	resume(pid, 0);

	struct sigaction sa = { 0 };
	sa.sa_handler = on_alarm;
	sigaction(SIGALRM, &sa, NULL);
	struct itimerval it = { { 0, 200000 }, { 0, 200000 } };
	setitimer(ITIMER_REAL, &it, NULL);

	while (nprocs > 0) {
		pid_t w = waitpid(-1, &st, __WALL);
		if (w < 0) {
			if (errno == EINTR) {
				check_timeouts();
				if (ostwin_hooks.tick && ostwin_hooks.tick()) {
					for (int k = 0; k < nprocs; k++)
						kill(procs[k].pid, SIGKILL);
					logev("\"ev\":\"stopped\"");
				}
				continue;
			}
			break;
		}
		if (WIFEXITED(st) || WIFSIGNALED(st)) {
			on_gone(w, st);
			continue;
		}
		if (!WIFSTOPPED(st))
			continue;
		struct proc *p = find(w);
		int sig = WSTOPSIG(st), ev = st >> 16;
		if (!p) {                       // a new child, before its parent's fork event
			p = add(w, PLAIN, -1);
			p->stopped_new = 1;     // its parent's fork event will say what it is
			continue;
		}
		if (!p->initialized) {          // its fork event came first; this is its first stop
			if (p->role == TWIN)
				init_twin(p, &pairs[p->pair]);
			else {
				p->initialized = 1;
				resume(w, 0);
			}
			continue;
		}
		if (sig == SIGTRAP && ev == PTRACE_EVENT_SECCOMP) {
			on_entry(p);
		} else if (sig == (SIGTRAP | 0x80)) {
			on_exit_stop(p);
		} else if (sig == SIGTRAP && (ev == PTRACE_EVENT_FORK || ev == PTRACE_EVENT_VFORK || ev == PTRACE_EVENT_CLONE)) {
			on_fork_event(p);
		} else if (sig == SIGTRAP && ev) {
			resume(w, 0);
		} else {
			resume(w, sig == SIGSTOP && p->stopped_new ? 0 : sig);
		}
	}
	for (int s = 0; s < nsecrets; s++)
		if (!strncmp(secrets[s].fake, fakedir, strlen(fakedir)))
			unlink(secrets[s].fake);
	rmdir(fakedir);
	if (root_status >= 0 && WIFEXITED(root_status))
		return WEXITSTATUS(root_status);
	if (root_status >= 0 && WIFSIGNALED(root_status))
		return 128 + WTERMSIG(root_status);
	return 0;
}
