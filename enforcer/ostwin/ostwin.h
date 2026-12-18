// ostwin as a library: agentbox --twin runs the twin supervisor in its own
// process and gives it the kernel's view through these hooks.
#ifndef OSTWIN_H
#define OSTWIN_H
#include <stdio.h>
#include <sys/types.h>

struct ostwin_hooks {
	// Is this file SECRET (kernel file labels)? Decides where a process splits.
	int (*file_secret)(dev_t dev, ino_t ino);
	// Does this task already carry SECRET (kernel task labels)?
	int (*task_tainted)(pid_t tid);
	// The real thread's connect matched its twin's: let it past R1, once.
	void (*connect_pass)(pid_t tid, const void *sockaddr, size_t len);
	// Called about every 200 ms (agentbox drains its event ring buffer).
	// Nonzero: stop now (kill every traced process and return).
	int (*tick)(void);
};
extern struct ostwin_hooks ostwin_hooks;

// In the child, after fork and before exec: stop for the tracer, install the filter.
void ostwin_child_prepare(void);
// In the parent: supervise child and everything it starts; returns its exit status.
int ostwin_run(pid_t child, double wait_sec, FILE *log);
#endif
