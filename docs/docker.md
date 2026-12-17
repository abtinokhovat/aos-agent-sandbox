# Working with agentbox in Docker

The image gives you a ready toolchain (clang, libbpf, bpftool, python3) and a
built `agentbox`. Whether it can also **enforce** depends on the kernel under
the container, not on the image.

## Why the kernel matters

agentbox is a set of BPF LSM programs. A container has no kernel of its own:
`agentbox` inside the container loads its programs into the kernel the
container runs on (on Linux: your host; on a Mac: the Linux VM that Docker
Desktop runs). That kernel must

1. accept BPF LSM programs: `bpf` in its `lsm=` boot list
   (`cat /sys/kernel/security/lsm`) and `CONFIG_BPF_LSM=y`;
2. expose BTF at `/sys/kernel/btf/vmlinux` (CO-RE relocation);
3. have cgroup v2 (the entrypoint mounts it beside v1 if needed).

The container needs `--privileged` (CAP_BPF, CAP_SYS_ADMIN, CAP_PERFMON,
writable cgroupfs, securityfs) and `--cgroupns=host`.

The hooks are **system-wide**: they see every process in that kernel, not only
the container. Use a disposable VM.

## Build and run

```sh
docker build -t agentbox .
docker run --rm -it --privileged --cgroupns=host -v "$PWD":/work agentbox
```

On start the container runs `agentbox-doctor`, which says which of the above
holds. `agentbox-doctor --smoke` also loads agentbox in audit mode and runs
`true`. Inside:

```sh
agentbox --policy /opt/agentbox/enforcer/policy/default.policy \
         --log /tmp/ab.jsonl -- bash         # the built copy
make -C /work/enforcer                       # or build your edited checkout
/work/enforcer/agentbox --policy /work/enforcer/policy/default.policy -- bash
```

Options: `-e AGENTBOX_REGEN_VMLINUX=1` regenerates `bpf/vmlinux.h` from the
running kernel and rebuilds (use it on a CO-RE relocation error);
`-e AGENTBOX_QUIET=1` skips the doctor.

On Apple Silicon the image builds as arm64 and the BPF objects are built with
`ARCH=arm64` automatically.

## On a Mac: what works where

| Where | Build, edit, unit tests, eval scripts | Load agentbox and enforce |
|---|---|---|
| Docker Desktop | yes | only if its VM kernel accepts BPF LSM; most likely not, as its `lsm=` list is not under your control. Run `agentbox-doctor` to see. |
| Lima / UTM / OrbStack VM with Ubuntu 24.04 | yes | yes, after adding `bpf` to `lsm=` and rebooting the VM |
| A Linux machine (the original Ubuntu 24.04 box) | yes | yes, same `lsm=` change |

### Enforcing VM on a Mac with Lima

```sh
brew install lima
limactl start --name=agentbox template://ubuntu-24.04
limactl shell agentbox
# inside the VM:
sudo sed -i 's/^GRUB_CMDLINE_LINUX="/&lsm=lockdown,capability,landlock,yama,apparmor,bpf /' /etc/default/grub
sudo update-grub && sudo reboot
# then (limactl shell agentbox again):
cat /sys/kernel/security/lsm            # must contain bpf
sudo apt-get install -y docker.io       # or build natively: see enforcer/README.md
cd /path/to/aos-agent-sandbox && sudo docker build -t agentbox . \
  && sudo docker run --rm -it --privileged --cgroupns=host -v "$PWD":/work agentbox
```

Running the container inside that VM is optional: there you can also build and
run agentbox natively (`make -C enforcer`).

## Checked

- Image builds on x86_64 (Ubuntu 24.04 base, clang 18, libbpf 1.3, bpftool 7.4);
  the BPF objects also compile with `ARCH=arm64`.
- On a cloud sandbox kernel (6.18, cgroup v1, `bpf` listed in `lsm=`) the
  doctor correctly reports that the kernel still refuses BPF LSM programs, and
  loading fails with `EPERM`; enforcement was not tested end to end here.
