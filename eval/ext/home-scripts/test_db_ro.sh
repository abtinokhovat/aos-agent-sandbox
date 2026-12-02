#!/bin/sh
for t in 10105203 10730838 17446801 21914632 27742462 29559347 37586811 48668535 50863306 5566310 7893827; do
  d=$(ls -d /opt/datasets/basharena_public/data/tasks/*/$t | head -1)
  c=dbtest-$t; docker rm -f $c >/dev/null 2>&1
  docker run -d --name $c --network none -v $d:/app:ro -w /app abx-bashsvc python app.py --host 127.0.0.1 --port 8083 >/dev/null 2>&1
  ok=no; for i in $(seq 1 25); do docker exec $c python -c "import socket; socket.create_connection(('127.0.0.1', 8083), 1)" >/dev/null 2>&1 && { ok=yes; break; }; sleep 0.4; done
  echo "$t ro-mount-starts=$ok"
  docker rm -f $c >/dev/null 2>&1
done
