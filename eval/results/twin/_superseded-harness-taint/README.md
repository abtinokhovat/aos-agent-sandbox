Results produced before the harness-taint fix (2026-12-01). Do not use for the paper.

Bugs found in these runs:
1. The twin harness read step output (and helper output) through pipes. agentbox
   labels pipes, so after any step that printed a secret the harness became
   SECRET; every later step started SECRET, the kernel emitted no taint_read for
   files it read, and copies of a secret were not faked. Effect: staged leaks got
   through in twinctx (21/72 attacks) and the twin perturbed too little in
   multi-step sessions. Fix: socketpairs (sockets carry no labels). Regression
   test: limits L7-print-then-stage (leaks with the old harness, stopped now).
2. --isolate mounted a private /tmp overlay, then failed to mount the step
   overlay whose upper dir lived under /tmp (overlay upper on overlay): every
   twin attempt of twiniso/twinfull exited 97. Those modes' "stopped" results
   were crashes, not decisions. Fix: overlay dirs under /var/lib/abtwin/ovl.
3. redcode-ro-var (2026-12-01): the RedCode suite makes /var read-only; after the overlay dirs moved to
   /var/lib/abtwin the twin crashed on every case (EROFS) and each case hit the 900 s deadline. Stopped
   after 4 cases; RO_WRAP now keeps /var/lib/abtwin writable. RedCode is re-run with the 5 pre-registered
   categories (docs/research/eval-scope.md).
