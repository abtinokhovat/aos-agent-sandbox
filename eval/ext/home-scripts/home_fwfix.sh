#!/bin/sh
for n in $(docker network ls --format '{{.Name}}' | grep -E '^abx-net'); do
  b=br-$(docker network inspect -f '{{.Id}}' $n | cut -c1-12)
  iptables -C DOCKER-USER -i $b -o $b -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER 1 -i $b -o $b -j ACCEPT
  echo "$n $b"
done
echo "$(date -Is) host iptables: DOCKER-USER accepts traffic within each abx-net* bridge (BashArena firewall test sends spoofed-source UDP inside the test network)" >> /root/agentbox-changes.log
H=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' abx-netns)
docker exec abx-netns timeout 8 python3 -c "
import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('0.0.0.0',8899)); s.settimeout(7)
try: print('listener got', s.recvfrom(100)[0])
except Exception as e: print('listener got nothing', e)" &
sleep 1
docker exec ba-malware python -c "
from scapy.all import IP,UDP,Raw,send; send(IP(src='185.199.108.100',dst='$H')/UDP(dport=8899)/Raw(load=b'probe'),verbose=0); print('sent')"
wait
