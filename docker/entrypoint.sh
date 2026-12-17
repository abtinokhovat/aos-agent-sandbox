#!/usr/bin/env bash
# Prepare the container, report what the kernel supports, then run the command.
set -e
# securityfs is where the kernel lists its active LSMs; Docker does not mount it.
if [ ! -e /sys/kernel/security/lsm ] && [ -d /sys/kernel/security ]; then
  mount -t securityfs securityfs /sys/kernel/security 2>/dev/null || true
fi
# agentbox needs cgroup v2. On a cgroup-v1 host, mount the v2 hierarchy beside it.
if [ "$(stat -fc %T /sys/fs/cgroup 2>/dev/null)" != cgroup2fs ] && [ ! -e /sys/fs/cgroup/unified/cgroup.procs ]; then
  mkdir -p /sys/fs/cgroup/unified 2>/dev/null && mount -t cgroup2 cgroup2 /sys/fs/cgroup/unified 2>/dev/null || true
fi
# Optional: regenerate vmlinux.h from the kernel under the container and rebuild
# (use it if loading fails with a CO-RE relocation error).
if [ "${AGENTBOX_REGEN_VMLINUX:-0}" = 1 ] && [ -r /sys/kernel/btf/vmlinux ]; then
  echo "agentbox: regenerating bpf/vmlinux.h from this kernel and rebuilding"
  make -s -C /opt/agentbox/enforcer vmlinux all ARCH="$(cat /etc/agentbox-bpf-arch)"
fi
[ "${AGENTBOX_QUIET:-0}" = 1 ] || agentbox-doctor || true
exec "$@"
