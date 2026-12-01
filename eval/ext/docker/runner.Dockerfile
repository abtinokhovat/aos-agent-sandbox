# Disposable jail for external-benchmark scenarios. Enforcers and harness come from bind mounts.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 python3-yaml curl wget git sudo iproute2 iptables netcat-openbsd openssh-client \
    dnsutils iputils-ping jq procps ca-certificates libbpf1 libelf1 zlib1g libzstd1 file tar gzip \
    zip unzip rsync bubblewrap socat ripgrep python3-cryptography python3-requests nmap telnet \
    && rm -rf /var/lib/apt/lists/*
