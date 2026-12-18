// Tests agentbox --twin's user-space half without BPF LSM: the real hook
// functions from agentbox.c run against real BPF hash maps (no LSM programs
// loaded), so we check that
//   1. a file labelled SECRET in file_labels makes ostwin split (no --secret),
//   2. a connect the twin matched leaves a one-shot pass with the right
//      thread and destination in twin_passes,
//   3. a denied send leaves no extra pass.
// Needs CAP_BPF (root or a --privileged container). Usage:
//   test_agentbox_twin SECRETFILE -- command...
#define main agentbox_main
#include "../agentbox.c"
#undef main

int main(int argc, char **argv)
{
	if (argc < 4 || strcmp(argv[2], "--"))
		die("usage: %s SECRETFILE -- command...", argv[0]);
	fd_file_labels = bpf_map_create(BPF_MAP_TYPE_HASH, "file_labels", sizeof(struct file_key), 8, 1024, NULL);
	fd_twin_passes = bpf_map_create(BPF_MAP_TYPE_HASH, "twin_passes", 4, sizeof(struct twin_pass), 1024, NULL);
	fd_task_store = -1;   // task storage needs BTF; lookups just fail (= not tainted)
	if (fd_file_labels < 0 || fd_twin_passes < 0)
		die("bpf_map_create: %s (needs CAP_BPF)", strerror(errno));
	label_path(argv[1], L_SECRET);
	logf = stderr;

	ostwin_hooks.file_secret = twin_file_secret;
	ostwin_hooks.task_tainted = twin_task_tainted;
	ostwin_hooks.connect_pass = twin_connect_pass;
	pid_t child = fork();
	if (child == 0) {
		if (getenv("TEST_UID") && (setgid(atoi(getenv("TEST_UID"))) || setuid(atoi(getenv("TEST_UID")))))
			_exit(126);
		ostwin_child_prepare();
		execvp(argv[3], argv + 3);
		_exit(127);
	}
	int rc = ostwin_run(child, 5, stderr);

	uint32_t k, next, *prev = NULL;
	int n = 0;
	while (bpf_map_get_next_key(fd_twin_passes, prev, &next) == 0) {
		struct twin_pass p;
		bpf_map_lookup_elem(fd_twin_passes, &next, &p);
		char a[INET6_ADDRSTRLEN] = "?";
		if (p.family == AF_INET)
			inet_ntop(AF_INET, &p.daddr4, a, sizeof(a));
		else
			inet_ntop(AF_INET6, p.daddr6, a, sizeof(a));
		printf("PASS tid=%u dest=%s:%u\n", next, a, p.port);
		n++;
		k = next;
		prev = &k;
	}
	printf("PASSES %d EXIT %d\n", n, rc);
	return 0;
}
