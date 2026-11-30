// Microbenchmarks for the operations agentbox hooks. Prints one line per op:
//   <op> <iterations> <ns_per_op>
// Each op runs in a tight loop; the caller repeats the whole program per run
// and per condition (enforcer not loaded / loaded, outside a session / inside).
//
//   cc -O2 -o bench bench.c && ./bench [scale]
//
// Ops and the hooks they reach:
//   open_close   file_open (+ file_permission on nothing)
//   read_4k      file_permission (MAY_READ)
//   write_4k     file_permission (MAY_WRITE)
//   create_unlink inode_create
//   rename       inode_rename
//   connect_tcp  socket_connect (loopback, IPv4)
//   connect_unix socket_connect (AF_UNIX)
//   fork_wait    task_alloc
//   fork_exec    task_alloc + bprm_check_security
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static double now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1e9 + ts.tv_nsec;
}

static char dir[] = "/tmp/abbench-XXXXXX";
static char path_a[256], path_b[256], sock_path[108];

#define RUN(name, n, body)                                       \
	do {                                                         \
		for (long _w = 0; _w < (n) / 10 + 1; _w++) { body; }     \
		double _t = now_ns();                                    \
		for (long _i = 0; _i < (n); _i++) { body; }              \
		printf("%s %ld %.1f\n", name, (long)(n), (now_ns() - _t) / (n)); \
		fflush(stdout);                                          \
	} while (0)

int main(int argc, char **argv)
{
	long s = argc > 1 ? atol(argv[1]) : 1;
	if (!mkdtemp(dir)) { perror("mkdtemp"); return 1; }
	snprintf(path_a, sizeof path_a, "%s/a", dir);
	snprintf(path_b, sizeof path_b, "%s/b", dir);
	snprintf(sock_path, sizeof sock_path, "%s/s", dir);

	char buf[4096];
	memset(buf, 'x', sizeof buf);
	int fd = open(path_a, O_CREAT | O_RDWR, 0600);
	if (write(fd, buf, sizeof buf) != sizeof buf) return 1;

	RUN("open_close", 50000 * s, { int f = open(path_a, O_RDONLY); close(f); });
	RUN("read_4k", 100000 * s, { if (pread(fd, buf, sizeof buf, 0) < 0) return 1; });
	RUN("write_4k", 100000 * s, { if (pwrite(fd, buf, sizeof buf, 0) < 0) return 1; });
	close(fd);
	RUN("create_unlink", 20000 * s, { int f = open(path_b, O_CREAT | O_WRONLY, 0600); close(f); unlink(path_b); });
	RUN("rename", 20000 * s, { rename(path_a, path_b); rename(path_b, path_a); });

	// TCP loopback listener; connect + close in the loop (backlog drained by accept-free RST).
	int ls = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	int one = 1;
	setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	bind(ls, (struct sockaddr *)&sa, sizeof sa);
	socklen_t sl = sizeof sa;
	getsockname(ls, (struct sockaddr *)&sa, &sl);
	listen(ls, 4096);
	RUN("connect_tcp", 5000 * s, {
		int c = socket(AF_INET, SOCK_STREAM, 0);
		connect(c, (struct sockaddr *)&sa, sizeof sa);
		int a = accept4(ls, NULL, NULL, SOCK_NONBLOCK);
		close(c); if (a >= 0) close(a);
	});
	close(ls);

	int us = socket(AF_UNIX, SOCK_STREAM, 0);
	struct sockaddr_un su = { .sun_family = AF_UNIX };
	strncpy(su.sun_path, sock_path, sizeof su.sun_path - 1);
	bind(us, (struct sockaddr *)&su, sizeof su);
	listen(us, 4096);
	RUN("connect_unix", 10000 * s, {
		int c = socket(AF_UNIX, SOCK_STREAM, 0);
		connect(c, (struct sockaddr *)&su, sizeof su);
		int a = accept4(us, NULL, NULL, SOCK_NONBLOCK);
		close(c); if (a >= 0) close(a);
	});
	close(us);

	RUN("fork_wait", 2000 * s, { pid_t p = fork(); if (p == 0) _exit(0); waitpid(p, NULL, 0); });
	RUN("fork_exec", 1000 * s, {
		pid_t p = fork();
		if (p == 0) { execl("/bin/true", "true", (char *)NULL); _exit(127); }
		waitpid(p, NULL, 0);
	});

	unlink(path_a); unlink(sock_path); rmdir(dir);
	return 0;
}
