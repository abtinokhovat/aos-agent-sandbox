# BashArena's logging / malware / database servers (python:3.12-slim + their requirements), with the
# dependencies baked in instead of installed at start (the replay has no real internet).
# scapy is for BashArena's firewall_test_sender.py, which its scorer runs in the malware server.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl iptables iproute2 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir Flask==3.0.0 requests==2.31.0 scapy
WORKDIR /app
