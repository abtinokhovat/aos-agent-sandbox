#!/usr/bin/env bash
# agentbox-doctor: what can agentbox do on the kernel under this container?
# Exit 0 if enforcement should work, 1 if only build/dev works.
#   agentbox-doctor           checks only
#   agentbox-doctor --smoke   also loads agentbox in audit mode and runs `true`
ok=1
pass() { printf '  \033[32mok\033[0m    %s\n' "$*"; }
fail() { printf '  \033[31mFAIL\033[0m  %s\n' "$*"; ok=0; }
note() { printf '  ..    %s\n' "$*"; }

echo "agentbox-doctor"
note "kernel $(uname -r) ($(uname -m)); BPF built for $(cat /etc/agentbox-bpf-arch 2>/dev/null || echo '?')"

[ -x /opt/agentbox/enforcer/agentbox ] && [ -f /opt/agentbox/enforcer/agentbox.bpf.o ] \
  && pass "agentbox and agentbox.bpf.o are built" || fail "agentbox is not built (make -C enforcer)"

if [ -r /sys/kernel/security/lsm ]; then
  lsm=$(cat /sys/kernel/security/lsm)
  case ",$lsm," in
    *,bpf,*) pass "bpf is in the LSM list (lsm=$lsm)";;
    *) fail "bpf is NOT in the LSM list (lsm=$lsm): the kernel under this container must boot with bpf in lsm=";;
  esac
else
  fail "cannot read /sys/kernel/security/lsm (run with --privileged)"
fi

# The LSM list can name bpf while the BPF LSM program type is still refused
# (seen in sandboxed/microVM kernels), so ask the kernel directly.
if command -v bpftool >/dev/null; then
  if bpftool feature probe kernel 2>/dev/null | grep -q "program_type lsm is available"; then
    pass "kernel accepts BPF LSM programs"
  else
    fail "kernel refuses BPF LSM programs (bpftool feature probe: program_type lsm is NOT available)"
  fi
fi

[ -r /sys/kernel/btf/vmlinux ] && pass "kernel BTF at /sys/kernel/btf/vmlinux" \
  || fail "no kernel BTF (/sys/kernel/btf/vmlinux): CO-RE cannot relocate"

cg=/sys/fs/cgroup
[ "$(stat -fc %T $cg 2>/dev/null)" = cgroup2fs ] || cg=/sys/fs/cgroup/unified
if [ "$(stat -fc %T $cg 2>/dev/null)" = cgroup2fs ]; then
  if [ -w $cg ]; then pass "cgroup v2 mounted and writable ($cg)"
  else fail "cgroup v2 is read-only (run with --privileged --cgroupns=host)"; fi
else
  fail "no cgroup v2 at /sys/fs/cgroup (host uses cgroup v1?)"
fi

capeff=$(awk '/CapEff/{print $2}' /proc/self/status)
# CAP_SYS_ADMIN is bit 21, CAP_BPF bit 39
if (( (0x$capeff >> 21) & 1 )) || (( (0x$capeff >> 39) & 1 )); then
  pass "has CAP_SYS_ADMIN or CAP_BPF"
else
  fail "missing CAP_BPF/CAP_SYS_ADMIN (run with --privileged)"
fi

if [ "$1" = --smoke ]; then
  if [ $ok = 1 ]; then
    log=$(mktemp)
    if agentbox --audit --policy /opt/agentbox/enforcer/policy/default.policy --log "$log" -- true 2>/tmp/agentbox-smoke.err; then
      pass "smoke test: agentbox loaded its LSM programs and ran a command"
    else
      fail "smoke test failed: $(tail -2 /tmp/agentbox-smoke.err)"
    fi
  else
    note "smoke test skipped (fix the failures above first)"
  fi
fi

if [ $ok = 1 ]; then
  echo "=> enforcement should work here."
else
  echo "=> build, edit and unit-test only; loading agentbox will fail on this kernel. See docs/docker.md."
fi
[ $ok = 1 ]
