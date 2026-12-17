# agentbox dev/run image.
#
#   docker build -t agentbox .
#   docker run --rm -it --privileged --cgroupns=host -v "$PWD":/work agentbox
#
# The BPF LSM programs are loaded into the HOST kernel (on a Mac: Docker
# Desktop's Linux VM), so enforcement only works when that kernel has `bpf`
# in its LSM list. See docs/docker.md. `agentbox-doctor` inside the container
# tells you what the kernel under it supports.
FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        clang llvm make gcc libc6-dev \
        libbpf-dev libelf-dev zlib1g-dev libzstd-dev \
        linux-tools-generic \
        python3 python3-yaml \
        curl git openssl iproute2 iptables ca-certificates sudo procps less vim-tiny \
    && rm -rf /var/lib/apt/lists/* \
    # bpftool ships under a kernel-versioned path; it works on any kernel.
    && ln -sf "$(ls -d /usr/lib/linux-tools/*/bpftool | head -1)" /usr/local/bin/bpftool

# BPF target arch for the bpf/ sources: x86 on amd64 hosts, arm64 on Apple Silicon.
ARG TARGETARCH
WORKDIR /opt/agentbox
COPY . .
RUN case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
        amd64) A=x86 ;; arm64) A=arm64 ;; *) A=x86 ;; esac \
    && echo "$A" > /etc/agentbox-bpf-arch \
    && make -C enforcer ARCH="$A" \
    && ln -s /opt/agentbox/enforcer/agentbox /usr/local/bin/agentbox

COPY docker/doctor.sh /usr/local/bin/agentbox-doctor
COPY docker/entrypoint.sh /usr/local/bin/agentbox-entrypoint
RUN chmod +x /usr/local/bin/agentbox-doctor /usr/local/bin/agentbox-entrypoint

ENTRYPOINT ["agentbox-entrypoint"]
CMD ["bash"]
