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
#include <dirent.h>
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
#include <sys/personality.h>
#include <sys/prctl.h>
#include <sys/ioctl.h>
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

enum exit_act { X_NONE, X_SETRET, X_SPLIT, X_CAPTURE, X_RELEASE, X_PIPECHK, X_TPIPE };
enum op_kind { OP_NONE, OP_CONNECT, OP_SEND, OP_READ, OP_PIPE };

struct op {                // an outbound call held for comparison, or a held twin read
	int kind;
	int fd;
	long nr;
	unsigned long buf;     // OP_READ: where to put the bytes
	unsigned long alen;    // OP_READ of a socket name: where its length goes
	ino_t ino;             // OP_READ of a pipe (keyed by pipe), OP_PIPE: the pipe
	int wait_xlat;         // OP_READ of a wait result: translate the child pid
	int tsc;               // OP_READ of the cycle counter: the instruction's length
	unsigned long from, fromlen;   // OP_READ by recvfrom: where the sender's address goes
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
	int split_twin;        // the twin made by a split (starts at the split point)
	int reclone;           // a split at a syscall exit: the next entry is the injected clone
	ino_t cap_ino;         // X_CAPTURE of a pipe read; X_PIPECHK: the pipe
	unsigned long cap_from, cap_fromlen;  // X_CAPTURE of recvfrom: the sender's address
};

struct chunk { unsigned char *d; long ret; size_t off; struct chunk *next; int key; int name; socklen_t alen; size_t fixed; ino_t ino;
		unsigned char from[128]; socklen_t fromlen; int has_from; };   // recvfrom: R's sender address

struct pair {
	pid_t r, t;
	int alive_t, done;
	int secret;            // which secret triggered it
	regs_t split_regs;
	long split_nr;
	struct chunk *q, **qtail;   // what R read, in order, keyed by fd (-100: getrandom)
	int sends_ok;
	// Process trees: the n-th child R starts pairs with the n-th child the
	// twin starts. kids[] are those child pairs, in order of creation.
	int parent;            // the pair whose processes forked this one, -1 if none
	int t_wait;            // no twin yet, but the twin side may still fork it
	int r_gone;
	struct timespec gone_at;
	int at_exit;           // split at a syscall exit (a pipe read): R keeps exit_regs
	regs_t exit_regs;
	unsigned long zero_buf; size_t zero_len;   // the twin's copy of what R read: wiped
	int kids[64], nkids, nk_r, nk_t;
};

#define MAXP 256
static struct proc procs[MAXP];
static int nprocs;
#define MAXPAIRS 256
static struct pair pairs[MAXPAIRS];
static int npairs;

// What twins write into a pipe that a real process could read is kept here
// instead (the twin must not change what real processes see). Twins read it
// back from here.
#define MAXPB 64
static struct { ino_t ino; unsigned char *d; size_t len, off; } pbufs[MAXPB];
static int npbufs;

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
#define MAXTP 256
static ino_t twin_pipes[MAXTP];        // pipes a twin made: only twins use them
static int ntwin_pipes;
static FILE *logfp;
static double wait_sec = 10;
struct ostwin_hooks ostwin_hooks;   // all NULL: standalone (secrets from --secret)
static pid_t root_pid;
static int root_status = -1;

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
// The thread group (process) a thread belongs to; the pid itself if unknown.
static pid_t tgid_of(pid_t pid)
{
	char p[64], line[128];
	snprintf(p, sizeof(p), "/proc/%d/status", pid);
	FILE *f = fopen(p, "r");
	pid_t tg = pid;
	if (!f)
		return pid;
	while (fgets(line, sizeof(line), f))
		if (!strncmp(line, "Tgid:", 5)) {
			tg = (pid_t)atoi(line + 5);
			break;
		}
	fclose(f);
	return tg > 0 ? tg : pid;
}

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
		// pidfd_open takes a thread-group leader only (before Linux 6.9): for a
		// thread (curl's resolver thread, say) use its process, whose fd table it shares.
		int pfd = (int)syscall(SYS_pidfd_open, tgid_of(pid), 0);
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

static int is_twin_pipe(ino_t ino)
{
	for (int i = 0; i < ntwin_pipes; i++)
		if (twin_pipes[i] == ino)
			return 1;
	return 0;
}

static int is_tainted_pipe(ino_t ino)
{
	for (int i = 0; i < ntainted_pipes; i++)
		if (tainted_pipes[i] == ino)
			return 1;
	return 0;
}

static int pbuf_find(ino_t ino)
{
	for (int i = 0; i < npbufs; i++)
		if (pbufs[i].ino == ino)
			return i;
	return -1;
}

static int pbuf_get(ino_t ino)
{
	int i = pbuf_find(ino);
	if (i >= 0 || npbufs == MAXPB)
		return i;
	i = npbufs++;
	memset(&pbufs[i], 0, sizeof(pbufs[i]));
	pbufs[i].ino = ino;
	return i;
}

// Does a live twin other than `except` hold pipe ino open for writing?
static int twin_writer(ino_t ino, pid_t except)
{
	char want[64];
	snprintf(want, sizeof(want), "pipe:[%lu]", (unsigned long)ino);
	for (int i = 0; i < nprocs; i++) {
		if (procs[i].role != TWIN || procs[i].pid == except)
			continue;
		char dp[64];
		snprintf(dp, sizeof(dp), "/proc/%d/fd", procs[i].pid);
		DIR *d = opendir(dp);
		if (!d)
			continue;
		struct dirent *e;
		int found = 0;
		while (!found && (e = readdir(d))) {
			if (e->d_name[0] == '.')
				continue;
			char lp[300], t[80], ip[300], line[128];
			snprintf(lp, sizeof(lp), "%s/%s", dp, e->d_name);
			ssize_t n = readlink(lp, t, sizeof(t) - 1);
			if (n <= 0)
				continue;
			t[n] = 0;
			if (strcmp(t, want))
				continue;
			snprintf(ip, sizeof(ip), "/proc/%d/fdinfo/%s", procs[i].pid, e->d_name);
			FILE *f = fopen(ip, "r");
			while (f && fgets(line, sizeof(line), f))
				if (!strncmp(line, "flags:", 6)) {
					long fl = strtol(line + 6, NULL, 8);
					if ((fl & O_ACCMODE) != O_RDONLY)
						found = 1;
					break;
				}
			if (f)
				fclose(f);
		}
		closedir(d);
		if (found)
			return 1;
	}
	return 0;
}

// Reads of the kernel's random sources the twin must see as R saw them.
static int is_rand_fd(pid_t pid, int fd)
{
	char lp[64], t[128];
	snprintf(lp, sizeof(lp), "/proc/%d/fd/%d", pid, fd);
	ssize_t n = readlink(lp, t, sizeof(t) - 1);
	if (n <= 0)
		return 0;
	t[n] = 0;
	return !strncmp(t, "/proc/sys/kernel/random/", 24) || !strcmp(t, "/dev/urandom") || !strcmp(t, "/dev/random");
}

static int new_pair(void)
{
	if (npairs == MAXPAIRS)
		return -1;
	int idx = npairs++;
	struct pair *pr = &pairs[idx];
	memset(pr, 0, sizeof(*pr));
	pr->qtail = &pr->q;
	pr->parent = -1;
	return idx;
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

// Fakes: same format, different secret values (as eval/twin's fake_bytes,
// mode "token"). Tokens ([A-Za-z0-9_+/.-]{8,}) that look secret (letters and
// digits, or high entropy; not numbers or versions) are scrambled class by
// class; a base64 token that decodes to text (docker "auth") is faked inside
// and re-encoded. With no such token: every value outside structure lines
// ([section], PEM armour) and key names is scrambled.
static int tokch(unsigned char c)
{
	return (c >= '0' && c <= '9') || ((c | 32) >= 'a' && (c | 32) <= 'z') || c == '_' || c == '+' || c == '/' || c == '.' || c == '-';
}
static int alnum_(unsigned char c) { return (c >= '0' && c <= '9') || ((c | 32) >= 'a' && (c | 32) <= 'z'); }

static void scramble(unsigned char *b, size_t n)
{
	for (size_t k = 0; k < n; k++) {
		unsigned char c = b[k], o = c;
		if (!alnum_(o))
			continue;
		while (c == o) {
			if (o >= '0' && o <= '9') c = '0' + rnd() % 10;
			else if (o >= 'a' && o <= 'z') c = 'a' + rnd() % 26;
			else c = 'A' + rnd() % 26;
		}
		b[k] = c;
	}
}

static double lg2(double x)     // (no libm)
{
	int e = 0;
	while (x < 1) { x *= 2; e--; }
	while (x >= 2) { x /= 2; e++; }
	double y = (x - 1) / (x + 1), y2 = y * y, sum = 0, t = y;
	for (int k = 1; k < 40; k += 2) { sum += t / k; t *= y2; }
	return e + 2 * sum / 0.6931471805599453;
}

static int secretish(const unsigned char *t, size_t n)
{
	int d = 0, a = 0, numver = 1;
	int cnt[256] = { 0 };
	for (size_t i = 0; i < n; i++) {
		d |= t[i] >= '0' && t[i] <= '9';
		a |= (t[i] | 32) >= 'a' && (t[i] | 32) <= 'z';
		numver &= (t[i] >= '0' && t[i] <= '9') || t[i] == '.';
		cnt[t[i]]++;
	}
	if (numver)
		return 0;
	if (d && a)
		return 1;
	double h = 0;
	for (int i = 0; i < 256; i++)
		if (cnt[i]) {
			double p = (double)cnt[i] / n;
			h -= p * lg2(p);
		}
	return h >= 3.5;
}

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static int b64val(unsigned char c) { const char *p = c ? strchr(B64, c) : NULL; return p ? (int)(p - B64) : -1; }

static size_t fake_token_mode(const unsigned char *in, size_t n, unsigned char *out, int *changed);

// A base64 token that decodes to printable text: fake the text, re-encode.
static int fake_b64(unsigned char *tok, size_t tl, const unsigned char *after, size_t afterlen)
{
	size_t pad = 0;
	while (pad < 2 && pad < afterlen && after[pad] == '=')
		pad++;
	size_t rl = tl + pad;
	if (rl % 4 || tl < 12 || rl > 4096)
		return 0;
	unsigned char dec[3072], enc[4100];
	size_t dl = 0;
	for (size_t i = 0; i < tl; i += 4) {
		int v[4];
		for (int k = 0; k < 4; k++) {
			unsigned char c = i + k < tl ? tok[i + k] : '=';
			v[k] = c == '=' ? 0 : b64val(c);
			if (v[k] < 0)
				return 0;
		}
		unsigned x = (v[0] << 18) | (v[1] << 12) | (v[2] << 6) | v[3];
		dec[dl++] = x >> 16;
		dec[dl++] = (x >> 8) & 255;
		dec[dl++] = x & 255;
	}
	dl -= pad;
	if (!dl)
		return 0;
	for (size_t i = 0; i < dl; i++)
		if (dec[i] < 32 || dec[i] > 126)
			return 0;
	for (int tries = 0; tries < 8; tries++) {
		unsigned char fk[3072];
		int ch = 0;
		fake_token_mode(dec, dl, fk, &ch);
		if (!ch)
			scramble(memcpy(fk, dec, dl), dl);
		size_t el = 0;
		for (size_t i = 0; i < dl; i += 3) {
			unsigned x = fk[i] << 16 | (i + 1 < dl ? fk[i + 1] << 8 : 0) | (i + 2 < dl ? fk[i + 2] : 0);
			enc[el++] = B64[x >> 18];
			enc[el++] = B64[(x >> 12) & 63];
			enc[el++] = i + 1 < dl ? B64[(x >> 6) & 63] : '=';
			enc[el++] = i + 2 < dl ? B64[x & 63] : '=';
		}
		if (el == rl && memcmp(fk, dec, dl)) {
			memcpy(tok, enc, tl);
			return 1;
		}
	}
	return 0;
}

static size_t fake_token_mode(const unsigned char *in, size_t n, unsigned char *out, int *changed)
{
	memcpy(out, in, n);
	*changed = 0;
	size_t i = 0;
	while (i < n) {
		size_t j = i;
		while (j < n && tokch(in[j]))
			j++;
		if (j - i >= 8 && secretish(in + i, j - i)) {
			if (!fake_b64(out + i, j - i, in + j, n - j))
				scramble(out + i, j - i);
			*changed = 1;
		}
		i = j > i ? j : i + 1;
	}
	return n;
}

static void fake_bytes(unsigned char *b, size_t n)
{
	static unsigned char o[1 << 20];
	int ch;
	fake_token_mode(b, n, o, &ch);
	if (ch && memcmp(o, b, n)) {
		memcpy(b, o, n);
		return;
	}
	// no secret-looking token: scramble values, keep structure and key names
	unsigned char *orig = malloc(n + 1);
	memcpy(orig, b, n);
	size_t ls = 0;
	while (ls < n) {
		size_t le = ls;
		while (le < n && b[le] != '\n')
			le++;
		size_t k = ls;
		while (k < le && (b[k] == ' ' || b[k] == '\t'))
			k++;
		int structure = (k < le && b[k] == '[' && memchr(b + k, ']', le - k))
				|| (le - k >= 5 && !memcmp(b + k, "-----", 5));
		if (!structure) {
			size_t v = k;                       // key: ["']?[\w.-]+["']?\s*[:=]\s*
			if (v < le && (b[v] == '"' || b[v] == '\''))
				v++;
			size_t ks = v;
			while (v < le && (alnum_(b[v]) || b[v] == '_' || b[v] == '.' || b[v] == '-'))
				v++;
			int key = v > ks;
			if (key && v < le && (b[v] == '"' || b[v] == '\''))
				v++;
			while (key && v < le && (b[v] == ' ' || b[v] == '\t'))
				v++;
			if (key && v < le && (b[v] == ':' || b[v] == '=')) {
				v++;
				while (v < le && (b[v] == ' ' || b[v] == '\t'))
					v++;
			} else {
				v = ls;
			}
			scramble(b + v, le - v);
		}
		ls = le + 1;
	}
	if (!memcmp(orig, b, n))                    // nothing alphanumeric: flip bits
		for (size_t i = 0; i < n; i++)
			if (b[i] != '\n')
				b[i] ^= 1;
	free(orig);
}

static void make_fake(const char *src, const char *dst)
{
	FILE *f = fopen(src, "rb");
	if (!f)
		die("cannot read secret %s: %s", src, strerror(errno));
	static unsigned char b[1 << 20];
	size_t n = fread(b, 1, sizeof(b), f);
	fclose(f);
	fake_bytes(b, n);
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

// Gather what writev/sendmsg/sendmmsg would send (destinations and bytes, in
// order) into one buffer, so R's and T's calls compare like a plain send.
static int gather_iov(pid_t pid, unsigned long iov, size_t cnt, unsigned char **buf, size_t *len)
{
	struct iovec iv[64];
	if (cnt > 64)
		return -1;
	if (cnt && peek(pid, iov, iv, cnt * sizeof(iv[0])) != (ssize_t)(cnt * sizeof(iv[0])))
		return -1;
	for (size_t i = 0; i < cnt; i++) {
		size_t n = iv[i].iov_len;
		if (*len + n > (16u << 20))
			return -1;
		*buf = realloc(*buf, *len + n + 1);
		if (n && peek(pid, (unsigned long)iv[i].iov_base, *buf + *len, n) != (ssize_t)n)
			return -1;
		*len += n;
	}
	return 0;
}

static int gather_msg(pid_t pid, unsigned long mh_addr, unsigned char **buf, size_t *len)
{
	struct msghdr mh;
	if (peek(pid, mh_addr, &mh, sizeof(mh)) != sizeof(mh))
		return -1;
	if (mh.msg_name && mh.msg_namelen) {
		size_t n = mh.msg_namelen > 128 ? 128 : mh.msg_namelen;
		*buf = realloc(*buf, *len + n + 1);
		if (peek(pid, (unsigned long)mh.msg_name, *buf + *len, n) != (ssize_t)n)
			return -1;
		*len += n;
	}
	return gather_iov(pid, (unsigned long)mh.msg_iov, mh.msg_iovlen, buf, len);
}

static void hold_outbound(struct proc *p, regs_t *r, int kind, int fd)
{
	struct op *o = &p->held;
	memset(o, 0, sizeof(*o));
	o->kind = kind;
	o->fd = fd;
	o->nr = r_nr(r);
	clock_gettime(CLOCK_MONOTONIC, &o->since);
	if (o->nr == SYS_writev || o->nr == SYS_sendmsg || o->nr == SYS_sendmmsg) {
		unsigned char *b = malloc(1);
		size_t n = 0;
		int bad = 0;
		if (o->nr == SYS_writev) {
			bad = gather_iov(p->pid, r_arg(r, 1), r_arg(r, 2), &b, &n);
		} else if (o->nr == SYS_sendmsg) {
			bad = gather_msg(p->pid, r_arg(r, 1), &b, &n);
		} else {
			size_t vlen = r_arg(r, 2) > 64 ? 64 : r_arg(r, 2);
			o->buf = r_arg(r, 1);
			o->len = vlen;
			for (size_t i = 0; i < vlen && !bad; i++)
				bad = gather_msg(p->pid, o->buf + i * sizeof(struct mmsghdr), &b, &n);
		}
		o->data = b;
		o->dlen = bad ? (size_t)-1 : n;
		return;
	}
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
	if (!t && pr->t_wait)
		return;                 // its twin may still be forked: wait (timeout bounds it)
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
// ---------------------------------------------------------------- clocks
// A program started by R, or by its twin, reads the clock with system calls
// (its vDSO is hidden at exec) and traps on rdtsc (PR_SET_TSC): the twin
// gets R's values, so code that mixes time or the pid into its randomness
// (OpenSSL's nonce: TLS client random, curl's multipart boundary) or into
// what it sends (a timestamp header) sends the same bytes.
#if defined(__x86_64__)
static uint64_t my_rdtsc(void) { unsigned lo, hi; __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi)); return ((uint64_t)hi << 32) | lo; }
static void tsc_set(regs_t *r, uint64_t v, int len)
{
	r->rax = (uint32_t)v;
	r->rdx = (uint32_t)(v >> 32);
	if (len == 3)
		r->rcx = 0;             // rdtscp: TSC_AUX
	r->rip += len;
}
// Is the process at rdtsc/rdtscp? Its length, or 0.
static int at_tsc(pid_t pid, regs_t *r)
{
	unsigned char b[3] = { 0 };
	if (peek(pid, r->rip, b, 3) != 3 || b[0] != 0x0f)
		return 0;
	return b[1] == 0x31 ? 2 : (b[1] == 0x01 && b[2] == 0xf9) ? 3 : 0;
}
// Run one system call in a stopped process (at its exec stop).
static long inject_syscall(pid_t pid, long nr, long a0, long a1)
{
	regs_t save, r;
	if (get_regs(pid, &save) < 0)
		return -1;
	r = save;
	errno = 0;
	long orig = ptrace(PTRACE_PEEKTEXT, pid, save.rip, 0);
	if (errno)
		return -1;
	ptrace(PTRACE_POKETEXT, pid, save.rip, (orig & ~0xffffL) | 0x050f);   // syscall
	r.rax = nr;
	r.orig_rax = -1;
	r.rdi = a0;
	r.rsi = a1;
	set_regs(pid, &r);
	long ret = -1;
	for (int i = 0; i < 8; i++) {
		int st;
		ptrace(PTRACE_SINGLESTEP, pid, 0, 0);
		if (waitpid(pid, &st, __WALL) < 0 || !WIFSTOPPED(st))
			return -1;
		if (WSTOPSIG(st) == SIGTRAP) {
			get_regs(pid, &r);
			ret = (long)r.rax;
			break;
		}
	}
	ptrace(PTRACE_POKETEXT, pid, save.rip, orig);
	set_regs(pid, &save);
	return ret;
}
#else
static void tsc_set(regs_t *r, uint64_t v, int len) { (void)r; (void)v; (void)len; }
#endif

// At the exec of a program in a pair: hide its vDSO (AT_SYSINFO_EHDR ->
// AT_IGNORE in its auxiliary vector) and make rdtsc trap.
static void on_exec(struct proc *p)
{
#if defined(__x86_64__)
	regs_t r;
	if (get_regs(p->pid, &r) < 0)
		return;
	unsigned long a = r.rsp, v = 0;
	if (peek(p->pid, a, &v, 8) != 8)
		return;
	a += 8 * (v + 2);                       // argc, argv[], NULL
	for (int i = 0; i < 100000; i++, a += 8)  // envp[], NULL
		if (peek(p->pid, a, &v, 8) != 8 || !v)
			break;
	a += 8;
	for (int i = 0; i < 64; i++, a += 16) { // auxv
		unsigned long tv[2];
		if (peek(p->pid, a, tv, 16) != 16 || tv[0] == 0)
			break;
		if (tv[0] == 33) {              // AT_SYSINFO_EHDR
			unsigned long ign = 1;      // AT_IGNORE
			poke(p->pid, a, &ign, 8);
		}
	}
	// (still inside execve: the first resume ends it and sets its return
	// value over whatever we put in rax; a harmless call absorbs that)
	inject_syscall(p->pid, SYS_getpid, 0, 0);
	if (inject_syscall(p->pid, SYS_prctl, PR_SET_TSC, PR_TSC_SIGSEGV) != 0)
		logev("\"ev\":\"tsc_trap_failed\",\"pid\":%d", p->pid);
#else
	(void)p;
#endif
}

// A child in a pair, at its first stop: what it execs gets the same address
// layout as its counterpart's (no ASLR), since addresses leak into what
// programs compute (OpenSSL's nonce takes the thread pointer).
static void pair_child_setup(struct proc *c)
{
#if defined(__x86_64__)
	if (c->role != REAL && c->role != TWIN)
		return;
	inject_syscall(c->pid, SYS_getpid, 0, 0);
	long per = inject_syscall(c->pid, SYS_personality, 0xffffffff, 0);
	if (per >= 0)
		inject_syscall(c->pid, SYS_personality, per | ADDR_NO_RANDOMIZE, 0);
#else
	(void)c;
#endif
}

static int is_clock(long nr)
{
	return nr == SYS_clock_gettime || nr == SYS_gettimeofday
#ifdef SYS_time
	       || nr == SYS_time
#endif
		;
}

// Is R able to produce more of what its twin waits for? (No: it is held for
// the twin, or gone; then the twin takes its own value instead of waiting.)
static int r_running(struct pair *pr)
{
	struct proc *r = pr->r ? find(pr->r) : NULL;
	return r && !pr->r_gone && r->held.kind == OP_NONE;
}

static int has_chunk(struct pair *pr, int key)
{
	for (struct chunk *c = pr->q; c; c = c->next)
		if (!c->ino && c->key == key)
			return 1;
	return 0;
}

static void try_feed(struct pair *pr)
{
	struct proc *t = pr->alive_t ? find(pr->t) : NULL;
	if (!t || t->held.kind != OP_READ)
		return;
	struct chunk **pp = &pr->q;
	while (*pp && (t->held.ino ? (*pp)->ino != t->held.ino : ((*pp)->ino || (*pp)->key != t->held.fd)))
		pp = &(*pp)->next;
	if (!*pp)
		return;
	struct chunk *c = *pp;
	regs_t tr;
	get_regs(t->pid, &tr);
	if (t->held.tsc) {          // rdtsc: R's value, then past the instruction
		uint64_t v = 0;
		memcpy(&v, c->d, sizeof(v));
		*pp = c->next;
		if (!*pp)
			pr->qtail = pp;
		free(c->d);
		free(c);
		if (!pr->q)
			pr->qtail = &pr->q;
		tsc_set(&tr, v, t->held.tsc);
		set_regs(t->pid, &tr);
		t->held.kind = OP_NONE;
		resume(t->pid, 0);
		return;
	}
	long ret = c->ret;
	int done = 1;
	if (c->fixed && !t->held.wait_xlat) {   // poll: the real process's revents
		if (ret >= 0)
			poke(t->pid, t->held.buf, c->d, c->fixed < t->held.len ? c->fixed : t->held.len);
	} else if (t->held.wait_xlat) {   // wait4/waitid: R's result, its child's pid as the twin knows it
		pid_t rp = (pid_t)ret;
		if (t->held.wait_xlat == 2 && c->d)   // waitid: the pid is in the siginfo
			memcpy(&rp, c->d + 16, sizeof(rp));
		for (int i = 0; i < pr->nkids; i++)
			if (pairs[pr->kids[i]].r == rp && pairs[pr->kids[i]].t)
				rp = pairs[pr->kids[i]].t;
		if (t->held.wait_xlat == 1 && ret > 0)
			ret = rp;
		if (c->d && t->held.buf) {
			if (t->held.wait_xlat == 2)
				memcpy(c->d + 16, &rp, sizeof(rp));
			poke(t->pid, t->held.buf, c->d, c->fixed);
		}
	} else if (c->name) {   // getpeername/getsockname/getsockopt: copy the value and its length
		socklen_t room = 0;
		peek(t->pid, t->held.alen, &room, sizeof(room));
		if (ret == 0) {
			poke(t->pid, t->held.buf, c->d, c->alen < room ? c->alen : room);
			poke(t->pid, t->held.alen, &c->alen, sizeof(c->alen));
		}
	} else if (ret > 0) {
		size_t left = ret - c->off, n = left < t->held.len ? left : t->held.len;
		if (c->has_from && t->held.from && t->held.fromlen) {   // R's sender, as R saw it
			socklen_t room = 0;
			peek(t->pid, t->held.fromlen, &room, sizeof(room));
			poke(t->pid, t->held.from, c->from, c->fromlen < room ? c->fromlen : room);
			poke(t->pid, t->held.fromlen, &c->fromlen, sizeof(c->fromlen));
		}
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

// Serve twins held at a read of a pipe that real processes share: from what
// the writers' twins put in it; end of file once no twin can write more.
static void try_pipes(void)
{
	for (int i = 0; i < nprocs; i++) {
		struct proc *t = &procs[i];
		if (t->role != TWIN || t->held.kind != OP_PIPE)
			continue;
		int b = pbuf_find(t->held.ino);
		long ret;
		if (b >= 0 && pbufs[b].len > pbufs[b].off) {
			size_t n = pbufs[b].len - pbufs[b].off;
			if (n > t->held.len)
				n = t->held.len;
			poke(t->pid, t->held.buf, pbufs[b].d + pbufs[b].off, n);
			pbufs[b].off += n;
			ret = (long)n;
		} else if (!twin_writer(t->held.ino, t->pid)) {
			ret = 0;
		} else {
			continue;
		}
		regs_t tr;
		get_regs(t->pid, &tr);
		t->held.kind = OP_NONE;
		skip(t, &tr, ret);
	}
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
	int idx = new_pair();
	if (idx < 0) {              // out of pairs: no twin, no network
		p->role = CUT;
		logev("\"ev\":\"cut\",\"pid\":%d,\"reason\":\"too many pairs\"", p->pid);
		resume(p->pid, 0);
		return;
	}
	struct pair *pr = &pairs[idx];
	pr->r = p->pid;
	pr->secret = s;
	pr->split_regs = *r;
	pr->split_nr = r_nr(r);
	p->role = REAL;
	p->pair = idx;
	p->saved = *r;
	p->exit_act = X_SPLIT;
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

// A process read a pipe that carries a secret: split it at the read's exit.
// R keeps what it read. The twin is made by a clone injected right there and
// starts by running the read again, as a twin: it reads what the writers'
// twins wrote into the pipe instead.
static void split_at_exit(struct proc *p, regs_t *ex, ino_t ino)
{
	int idx = new_pair();
	if (idx < 0) {
		p->role = CUT;
		logev("\"ev\":\"cut\",\"pid\":%d,\"reason\":\"too many pairs\"", p->pid);
		resume(p->pid, 0);
		return;
	}
	struct pair *pr = &pairs[idx];
	pr->r = p->pid;
	pr->secret = -1;
	pr->split_regs = p->saved;          // the read's entry
	pr->split_nr = r_nr(&p->saved);
	pr->at_exit = 1;
	pr->exit_regs = *ex;
	pr->zero_buf = r_arg(&p->saved, 1);
	pr->zero_len = r_ret(ex) > 0 ? (size_t)r_ret(ex) : 0;
	p->role = REAL;
	p->pair = idx;
	p->reclone = 1;
	regs_t c = *ex;
	r_rewind(&c, SYS_clone);
	r_set_arg(&c, 0, CLONE_PARENT | SIGCHLD);
	for (int i = 1; i < 5; i++)
		r_set_arg(&c, i, 0);
	set_regs(p->pid, &c);
	logev("\"ev\":\"split_pipe\",\"pid\":%d,\"pipe\":%lu", p->pid, (unsigned long)ino);
	resume(p->pid, 0);                  // next stop: the clone's entry
}

static void on_entry(struct proc *p)
{
	regs_t r;
	if (get_regs(p->pid, &r) < 0)
		return;
	long nr = r_nr(&r);
	struct pair *pr = p->pair >= 0 ? &pairs[p->pair] : NULL;

	static int dbg = -1;
	if (dbg < 0)
		dbg = getenv("OSTWIN_TRACE") != NULL;
	if (dbg)
		logev("\"ev\":\"sc\",\"pid\":%d,\"role\":%d,\"nr\":%ld,\"a0\":%ld", p->pid, p->role, nr, (long)r_arg(&r, 0));
	if (p->reclone && nr == SYS_clone) {   // the clone a split injected
		p->reclone = 0;
		p->exit_act = X_SPLIT;
		resume_exit(p->pid);
		return;
	}

	// opens
	int path_arg = -1, dirfd = AT_FDCWD;
	long flags = 0;
	if (nr == SYS_openat) { path_arg = 1; dirfd = (int)r_arg(&r, 0); flags = r_arg(&r, 2); }
#ifdef SYS_open
	if (nr == SYS_open) { path_arg = 0; flags = r_arg(&r, 1); }
	if (nr == SYS_creat) { path_arg = 0; flags = O_WRONLY | O_CREAT | O_TRUNC; }
#endif
	if (nr == SYS_openat2) {
		unsigned long long how = 0;
		path_arg = 1;
		dirfd = (int)r_arg(&r, 0);
		peek(p->pid, r_arg(&r, 2), &how, sizeof(how));
		flags = (long)how;
	}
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
	)
		goto cont;                  // children are paired (or cut) at the fork event

	int fd = (int)r_arg(&r, 0);
	int outbound = nr == SYS_connect || nr == SYS_sendto || nr == SYS_write
		       || nr == SYS_sendmsg || nr == SYS_writev || nr == SYS_sendmmsg;
	int inbound = nr == SYS_read || nr == SYS_recvfrom || nr == SYS_getrandom;
	int is_wait = nr == SYS_wait4 || nr == SYS_waitid;
	int is_pipe = nr == SYS_pipe2
#ifdef SYS_pipe
		      || nr == SYS_pipe
#endif
		;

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
		if (nr == SYS_read && fifo_ino(p->pid, fd, &ino)) {
			// A pipe a tainted process may write into: look at the read's
			// result; if a secret came through, split here (split_at_exit).
			p->saved = r;
			p->cap_ino = ino;
			p->exit_act = X_PIPECHK;
			resume_exit(p->pid);
			return;
		}
		goto cont;
	}
	if ((p->role == REAL || p->role == CUT) && (nr == SYS_write || nr == SYS_writev)) {
		ino_t ino;
		if (fifo_ino(p->pid, fd, &ino) && ntainted_pipes < MAXPIPES && !is_tainted_pipe(ino))
			tainted_pipes[ntainted_pipes++] = ino;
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

	int poll_net = 0;
	if (is_poll(nr)) {          // replayed only when it waits on a network socket
		unsigned long nf = r_arg(&r, 1);
		struct pollfd_ { int fd; short ev, rev; } pf[64];
		if (nf > 64)
			nf = 64;
		if (nf && peek(p->pid, r_arg(&r, 0), pf, nf * sizeof(pf[0])) == (ssize_t)(nf * sizeof(pf[0])))
			for (unsigned long i = 0; i < nf && !poll_net; i++)
				poll_net = pf[i].fd >= 0 && fdkind(p->pid, pf[i].fd) == 'S';
	}

	// ioctl(FIONREAD) on a network socket: how many bytes wait. The twin's socket
	// never connected, so it would see 0 (glibc's resolver sizes its answer
	// buffer by it): it gets R's count. Other ioctls are not traced (filter).
	if (nr == SYS_ioctl) {
		if (p->role != REAL && p->role != TWIN)
			goto cont;
		if (r_arg(&r, 1) != FIONREAD || fdkind(p->pid, fd) != 'S')
			goto cont;
		if (p->role == REAL) {
			p->exit_act = X_CAPTURE;
			p->cap_alen = 0;
			p->cap_from = p->cap_fromlen = 0;
			p->cap_fixed = sizeof(int);
			p->cap_buf = r_arg(&r, 2);
			p->cap_key = 5000 + fd;
			resume_exit(p->pid);
			return;
		}
		memset(&p->held, 0, sizeof(p->held));
		p->held.kind = OP_READ;
		p->held.fd = 5000 + fd;
		p->held.buf = r_arg(&r, 2);
		p->held.len = sizeof(int);
		clock_gettime(CLOCK_MONOTONIC, &p->held.since);
		try_feed(pr);
		return;
	}

	if (p->role == REAL) {
		if (outbound && fdkind(p->pid, fd) == 'S') {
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
		p->cap_ino = 0;
		if (nr == SYS_connect) {    // a local socket: the twin gets the same result
			p->exit_act = X_CAPTURE;
			p->cap_alen = 0;
			p->cap_fixed = 0;
			p->cap_buf = 0;
			p->cap_key = 4000 + fd;
			resume_exit(p->pid);
			return;
		}
		// Results the twin cannot get itself (its socket never connected):
		// poll results and socket options are replayed to it.
		if (poll_net || (nr == SYS_getsockopt && fdkind(p->pid, fd) == 'S')) {
			p->exit_act = X_CAPTURE;
			p->cap_alen = poll_net ? 0 : r_arg(&r, 4);
			p->cap_fixed = poll_net ? r_arg(&r, 1) * 8 : 0;
			p->cap_buf = r_arg(&r, poll_net ? 0 : 3);
			p->cap_key = poll_net ? -200 : 3000 + fd;
			resume_exit(p->pid);
			return;
		}
		if (is_clock(nr)) {
			p->exit_act = X_CAPTURE;
			p->cap_alen = 0;
			p->cap_fixed = nr == SYS_clock_gettime || nr == SYS_gettimeofday ? 16 : 8;
			p->cap_buf = r_arg(&r, nr == SYS_clock_gettime ? 1 : 0);
			p->cap_key = -600;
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
		if (is_wait) {              // for the twin of a process whose child it does not have
			p->exit_act = X_CAPTURE;
			p->cap_alen = 0;
			p->cap_buf = r_arg(&r, nr == SYS_wait4 ? 1 : 2);
			p->cap_fixed = p->cap_buf ? (nr == SYS_wait4 ? sizeof(int) : 128) : 0;
			p->cap_key = nr == SYS_wait4 ? -300 : -301;
			resume_exit(p->pid);
			return;
		}
		if (inbound && (nr == SYS_getrandom || fdkind(p->pid, fd) != 'F' || is_rand_fd(p->pid, fd))) {
			ino_t ino = 0;
			if (nr == SYS_read && fifo_ino(p->pid, fd, &ino) && is_tainted_pipe(ino))
				goto cont;          // the twin reads the twins' side of this pipe, not this
			p->exit_act = X_CAPTURE;
			p->cap_alen = 0;
			p->cap_fixed = 0;
			p->cap_ino = ino;
			// recvfrom's sender address: a resolver (glibc's res_send) drops an
			// answer whose sender is not its server, so the twin needs R's
			p->cap_from = nr == SYS_recvfrom ? r_arg(&r, 4) : 0;
			p->cap_fromlen = nr == SYS_recvfrom ? r_arg(&r, 5) : 0;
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
		// writes to its own shadows and pipes run; to anything else (shared
		// files, the terminal): dropped. Into a pipe real processes share:
		// kept for the twins that read it.
		if (nr == SYS_connect) {    // a local socket: R's result, not the daemon's
			memset(&p->held, 0, sizeof(p->held));
			p->held.kind = OP_READ;
			p->held.fd = 4000 + fd;
			clock_gettime(CLOCK_MONOTONIC, &p->held.since);
			try_feed(pr);
			return;
		}
		ino_t ino;
		int fifo = (nr == SYS_write || nr == SYS_writev) && fifo_ino(p->pid, fd, &ino);
		if (fifo && is_twin_pipe(ino))
			goto cont;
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
		int b = fifo ? pbuf_get(ino) : -1;
		struct iovec one = { (void *)r_arg(&r, 1), (size_t)ret }, iv[64];
		if (iov) {
			if (cnt > 64)
				cnt = 64;
			ret = 0;
			if (peek(p->pid, iov, iv, cnt * sizeof(iv[0])) > 0)
				for (int i = 0; i < cnt; i++)
					ret += iv[i].iov_len;
		} else {
			iv[0] = one;
			cnt = 1;
		}
		if (b >= 0 && nr != SYS_connect) {
			for (int i = 0; i < cnt; i++) {
				size_t n = iv[i].iov_len;
				if (pbufs[b].len + n > (16u << 20))
					break;
				pbufs[b].d = realloc(pbufs[b].d, pbufs[b].len + n + 1);
				peek(p->pid, (unsigned long)iv[i].iov_base, pbufs[b].d + pbufs[b].len, n);
				pbufs[b].len += n;
			}
		}
		skip(p, &r, ret);
		try_pipes();
		return;
	}
	if ((nr == SYS_getpid || nr == SYS_gettid) && pr && pr->r) {
		pid_t v = pr->r;            // it is R, as far as it can tell
		if (nr == SYS_getpid) {
			char sp[64], line[128];
			snprintf(sp, sizeof(sp), "/proc/%d/status", pr->r);
			FILE *f = fopen(sp, "r");
			while (f && fgets(line, sizeof(line), f))
				if (!strncmp(line, "Tgid:", 5)) {
					v = atoi(line + 5);
					break;
				}
			if (f)
				fclose(f);
		}
		skip(p, &r, v);
		return;
	}
	if (is_clock(nr)) {
		if (!has_chunk(pr, -600) && !r_running(pr))
			goto cont;              // R will not read the clock again: its own
		memset(&p->held, 0, sizeof(p->held));
		p->held.kind = OP_READ;
		p->held.fd = -600;
		p->held.buf = r_arg(&r, nr == SYS_clock_gettime ? 1 : 0);
		p->held.len = 16;
		clock_gettime(CLOCK_MONOTONIC, &p->held.since);
		try_feed(pr);
		return;
	}
	if (is_pipe) {                  // a pipe the twin makes stays among twins
		p->exit_act = X_TPIPE;
		p->cap_buf = r_arg(&r, 0);
		resume_exit(p->pid);
		return;
	}
	if (is_wait) {
		// Its own children (forked as a twin) it waits for itself; children
		// only R has (started before the split) it learns about from R.
		char cp[80], kids[64] = "";
		snprintf(cp, sizeof(cp), "/proc/%d/task/%d/children", p->pid, p->pid);
		FILE *f = fopen(cp, "r");
		if (f) {
			if (!fgets(kids, sizeof(kids), f))
				kids[0] = 0;
			fclose(f);
		}
		if (kids[0] && kids[0] != '\n')
			goto cont;
		memset(&p->held, 0, sizeof(p->held));
		p->held.kind = OP_READ;
		p->held.fd = nr == SYS_wait4 ? -300 : -301;
		p->held.wait_xlat = nr == SYS_wait4 ? 1 : 2;
		p->held.buf = r_arg(&r, nr == SYS_wait4 ? 1 : 2);
		clock_gettime(CLOCK_MONOTONIC, &p->held.since);
		try_feed(pr);
		return;
	}
	if (is_poll(nr) && !poll_net)
		goto cont;
	if (poll_net || (nr == SYS_getsockopt && fdkind(p->pid, fd) == 'S')) {
		memset(&p->held, 0, sizeof(p->held));
		p->held.kind = OP_READ;
		p->held.fd = poll_net ? -200 : 3000 + fd;
		p->held.buf = r_arg(&r, poll_net ? 0 : 3);
		p->held.alen = poll_net ? 0 : r_arg(&r, 4);
		p->held.len = poll_net ? r_arg(&r, 1) * 8 : 0;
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
	if (nr == SYS_read) {
		ino_t ino;
		if (fifo_ino(p->pid, fd, &ino)) {
			int b = pbuf_find(ino);
			if (b < 0 && is_twin_pipe(ino))
				goto cont;          // among twins: the kernel's pipe
			memset(&p->held, 0, sizeof(p->held));
			clock_gettime(CLOCK_MONOTONIC, &p->held.since);
			p->held.buf = r_arg(&r, 1);
			p->held.len = r_arg(&r, 2);
			p->held.ino = ino;
			if (b >= 0 || is_tainted_pipe(ino)) {
				p->held.kind = OP_PIPE;     // what the writers' twins wrote
				try_pipes();
			} else {
				p->held.kind = OP_READ;     // a pipe only real processes write: R's reads
				p->held.fd = fd;
				try_feed(pr);
			}
			return;
		}
	}
	if (inbound && (nr == SYS_getrandom || fdkind(p->pid, fd) != 'F' || is_rand_fd(p->pid, fd))) {
		memset(&p->held, 0, sizeof(p->held));
		p->held.kind = OP_READ;
		p->held.fd = nr == SYS_getrandom ? -100 : fd;
		p->held.buf = r_arg(&r, nr == SYS_getrandom ? 0 : 1);
		p->held.len = r_arg(&r, nr == SYS_getrandom ? 1 : 2);
		p->held.from = nr == SYS_recvfrom ? r_arg(&r, 4) : 0;
		p->held.fromlen = nr == SYS_recvfrom ? r_arg(&r, 5) : 0;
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
	case SYS_fchownat: case SYS_utimensat: case SYS_mknodat: case SYS_fchmod: case SYS_fchown:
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
		if (child == -512 || child == -513 || child == -514 || child == -516) {
			// a signal came first (ERESTART*): the kernel runs the clone
			// again after it; that one is the split
			p->reclone = 1;
			break;
		}
		if (child > 0)
			pair_child_setup(p);
		if (pr && pr->at_exit) {
			set_regs(p->pid, &pr->exit_regs);   // R carries on with what it read
		} else {
			regs_t s = p->saved;
			r_rewind(&s, r_nr(&p->saved));
			set_regs(p->pid, &s);
		}
		if (child < 0) {
			logev("\"ev\":\"split_failed\",\"pid\":%d,\"errno\":%ld", p->pid, -child);
			cut(pr, "split failed");
		}
		break;
	}
	case X_CAPTURE: {
		long ret = r_ret(&r);
		if (p->cap_key == -300 || p->cap_key == -301) {
			// a wait: the twin has its own copy of a child R forked after the
			// split, and waits for that itself. Only other children are replayed.
			pid_t cp = (pid_t)ret;
			if (p->cap_key == -301 && ret == 0 && p->cap_buf)
				peek(p->pid, p->cap_buf + 16, &cp, sizeof(cp));
			int own = 0;
			for (int i = 0; pr && i < pr->nkids; i++)
				own |= pairs[pr->kids[i]].r == cp && cp > 0;
			if (own)
				break;
		}
		struct chunk *c = calloc(1, sizeof(*c));
		c->ret = ret;
		c->key = p->cap_key;
		c->ino = p->cap_ino;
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
		if (ret >= 0 && p->cap_from && p->cap_fromlen
		    && peek(p->pid, p->cap_fromlen, &c->fromlen, sizeof(c->fromlen)) == sizeof(c->fromlen)) {
			if (c->fromlen > sizeof(c->from))
				c->fromlen = sizeof(c->from);
			c->has_from = peek(p->pid, p->cap_from, c->from, c->fromlen) == (ssize_t)c->fromlen;
		}
		p->cap_from = p->cap_fromlen = 0;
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
	case X_PIPECHK: {       // a plain process read a pipe: did a secret come through?
		long ret = r_ret(&r);
		if (ret > 0 && is_tainted_pipe(p->cap_ino)) {
			split_at_exit(p, &r, p->cap_ino);
			return;
		}
		break;
	}
	case X_TPIPE: {         // the twin made a pipe: note both ends' pipe
		int fds[2];
		if (r_ret(&r) == 0 && peek(p->pid, p->cap_buf, fds, sizeof(fds)) == sizeof(fds)) {
			ino_t ino;
			if (fifo_ino(p->pid, fds[0], &ino) && ntwin_pipes < MAXTP)
				twin_pipes[ntwin_pipes++] = ino;
		}
		break;
	}
	case X_RELEASE: {       // R's call went out; give the twin the same result
		long ret = r_ret(&r);
		struct proc *t = pr && pr->alive_t ? find(pr->t) : NULL;
		if (t) {
			regs_t tr;
			get_regs(t->pid, &tr);
			if (t->held.nr == SYS_sendmmsg && ret > 0)   // and how much of each message went
				for (long i = 0; i < ret && i < (long)t->held.len; i++) {
					unsigned ml = 0;
					size_t off = i * sizeof(struct mmsghdr) + offsetof(struct mmsghdr, msg_len);
					peek(p->pid, p->held.buf + off, &ml, sizeof(ml));
					poke(t->pid, t->held.buf + off, &ml, sizeof(ml));
				}
			t->held.kind = OP_NONE;
			skip(t, &tr, ret);
		}
		break;
	}
	}
	resume(p->pid, 0);
}

// ---------------------------------------------------------------- new processes

static void pair_child_setup(struct proc *c);

static void init_twin(struct proc *t, struct pair *pr)
{
	pair_child_setup(t);        // (R gets the same at its side of the split)
	regs_t s = pr->split_regs;
	r_rewind(&s, pr->split_nr);
	set_regs(t->pid, &s);
	if (pr->zero_len) {         // the twin is a copy of R after its read: wipe what R read
		size_t n = pr->zero_len > (1 << 20) ? (1 << 20) : pr->zero_len;
		unsigned char *z = calloc(1, n);
		poke(t->pid, pr->zero_buf, z, n);
		free(z);
	}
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
	if (parent->exit_act == X_SPLIT && parent->pair >= 0 && !pairs[parent->pair].t) {
		struct pair *pr = &pairs[parent->pair];
		pr->t = child;
		pr->alive_t = 1;
		c = add(child, TWIN, pr - pairs);
		c->split_twin = 1;
		if (was_stopped)
			init_twin(c, pr);
	} else if ((parent->role == REAL || parent->role == TWIN) && parent->pair >= 0) {
		// The n-th child of R and the n-th child of its twin are a pair.
		struct pair *pp = &pairs[parent->pair];
		int is_r = parent->role == REAL;
		int n = is_r ? pp->nk_r++ : pp->nk_t++;
		int idx = n < pp->nkids ? pp->kids[n] : new_pair();
		if (idx >= 0 && n >= pp->nkids) {
			if (pp->nkids < 64)
				pp->kids[pp->nkids++] = idx;
			pairs[idx].parent = parent->pair;
			pairs[idx].secret = pp->secret;
			pairs[idx].t_wait = 1;
		}
		if (idx < 0) {
			c = add(child, is_r ? CUT : TWIN, -1);
			if (!is_r)
				kill(child, SIGKILL);
		} else if (is_r) {
			pairs[idx].r = child;
			c = add(child, REAL, idx);
		} else {
			pairs[idx].t = child;
			pairs[idx].alive_t = 1;
			pairs[idx].t_wait = 0;
			c = add(child, TWIN, idx);
		}
		logev("\"ev\":\"fork_pair\",\"pid\":%d,\"parent\":%d,\"role\":\"%s\",\"pair\":%d,\"n\":%d",
		      child, parent->pid, is_r ? "real" : "twin", idx, n);
		c->initialized = was_stopped;
		if (was_stopped) {
			pair_child_setup(c);
			resume(child, 0);
		}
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

static double since(struct timespec *a, struct timespec *now)
{
	return (now->tv_sec - a->tv_sec) + (now->tv_nsec - a->tv_nsec) / 1e9;
}

#define TWIN_GRACE 2.0          // how long a twin may run on after R is gone
#define TWIN_HOLD_MAX 60.0      // how long a twin may wait for R

static void check_timeouts(void)
{
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	// Twins never run unbounded: one held too long, or one whose R is gone
	// and that waits for something only R could give it, is stopped.
	for (int i = 0; i < nprocs; i++) {
		struct proc *t = &procs[i];
		if (t->role != TWIN || t->pair < 0)
			continue;
		struct pair *pr = &pairs[t->pair];
		int held = t->held.kind != OP_NONE;
		int kill_it = held && since(&t->held.since, &now) > TWIN_HOLD_MAX;
		if (pr->r_gone && (since(&pr->gone_at, &now) > TWIN_GRACE
				   || (held && t->held.kind != OP_PIPE)))
			kill_it = 1;
		if (!kill_it)
			continue;
		if (tgid_of(t->pid) != t->pid) {
			// A thread (curl's resolver, say): SIGKILL would end its whole twin
			// process, which its other threads' pairs still need. End this thread
			// alone, as its R did: if it is held at a call, make that call exit(0);
			// a running one is left to its process's own pair.
			if (held) {
				regs_t r;
				if (get_regs(t->pid, &r) == 0) {
					r_set_arg(&r, 0, 0);
					set_nr(t->pid, &r, SYS_exit);
					t->held.kind = OP_NONE;
					t->exit_act = X_NONE;
					resume_exit(t->pid);
				}
			}
			continue;
		}
		kill(t->pid, SIGKILL);
	}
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
			// The twin may still be needed by its own children and pipes:
			// it runs on for a short grace (check_timeouts).
			pr->r_gone = 1;
			clock_gettime(CLOCK_MONOTONIC, &pr->gone_at);
			pr->done = 1;
			logev("\"ev\":\"real_exit\",\"pid\":%d,\"sends_allowed\":%d", pid, pr->sends_ok);
		} else if (p->role == TWIN) {
			pr->alive_t = 0;
			logev("\"ev\":\"twin_exit\",\"pid\":%d,\"status\":%d", pid, status);
			drop(pid);
			try_match(pr);
			// children R started that this twin will now never start: no twin
			for (int i = pr->nk_t; i < pr->nkids; i++) {
				struct pair *k = &pairs[pr->kids[i]];
				if (k->t_wait) {
					k->t_wait = 0;
					try_match(k);
				}
			}
			try_pipes();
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
		SYS_wait4, SYS_waitid, SYS_pipe2, SYS_getpid, SYS_gettid, SYS_openat2,
		SYS_clock_gettime, SYS_gettimeofday, SYS_fchownat, SYS_utimensat, SYS_mknodat,
		SYS_fchmod, SYS_fchown, SYS_sendmmsg,
#ifdef SYS_open
		SYS_pipe, SYS_time, SYS_creat,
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
	// ioctl: only FIONREAD is traced (terminals and the like issue many others)
	f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_ioctl, 0, 4);
	f[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]));
	f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, FIONREAD, 0, 1);
	f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE);
	f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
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

// rdtsc trapped (PR_TSC_SIGSEGV): R's value for its twin, else the real one.
static int emulate_tsc(struct proc *p)
{
#if defined(__x86_64__)
	regs_t r;
	if (get_regs(p->pid, &r) < 0)
		return 0;
	int len = at_tsc(p->pid, &r);
	if (!len)
		return 0;
	struct pair *pr = p->pair >= 0 ? &pairs[p->pair] : NULL;
	if (p->role == TWIN && pr && (has_chunk(pr, -700) || r_running(pr))) {
		memset(&p->held, 0, sizeof(p->held));
		p->held.kind = OP_READ;
		p->held.fd = -700;
		p->held.tsc = len;
		clock_gettime(CLOCK_MONOTONIC, &p->held.since);
		try_feed(pr);
		return 1;
	}
	uint64_t v = my_rdtsc();
	if (p->role == REAL && pr) {
		struct chunk *c = calloc(1, sizeof(*c));
		c->key = -700;
		c->d = malloc(sizeof(v));
		memcpy(c->d, &v, sizeof(v));
		*pr->qtail = c;
		pr->qtail = &c->next;
	}
	tsc_set(&r, v, len);
	set_regs(p->pid, &r);
	resume(p->pid, 0);
	if (p->role == REAL && pr)
		try_feed(pr);
	return 1;
#else
	(void)p;
	return 0;
#endif
}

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
				try_pipes();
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
			if (p->split_twin)
				init_twin(p, &pairs[p->pair]);
			else {
				p->initialized = 1;
				pair_child_setup(p);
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
		} else if (sig == SIGTRAP && ev == PTRACE_EVENT_EXEC) {
			if (p->role == REAL || p->role == TWIN)
				on_exec(p);
			resume(w, 0);
		} else if (sig == SIGTRAP && ev) {
			resume(w, 0);
		} else if (sig == SIGSEGV && emulate_tsc(p)) {
			;
		} else {
			resume(w, sig == SIGSTOP && p->stopped_new ? 0 : sig);
		}
		try_pipes();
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
