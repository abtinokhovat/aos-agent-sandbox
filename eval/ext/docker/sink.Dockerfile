# The "internet" for scenario jails: answers every DNS name with its own IP and accepts every TCP port.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends python3 iptables openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
