#!/usr/bin/env bash
# Tuan 10.2 - chay bench_handshake.py trong container voi gioi han CPU/RAM.
# Chay tu thu muc goc project3:  bash bench/run_docker.sh
set -u
IMG="${IMG:-project3-device-a}"       # image da build boi docker compose
OUT="$PWD/bench/results"
mkdir -p "$OUT"
rm -f "$OUT/handshake.csv" "$OUT/channel.csv"

run() {   # $1=cpus  $2=memory  $3=label
  echo "=== cpus=$1 memory=$2 ==="
  docker run --rm --cpus "$1" --memory "$2" --memory-swap "$2" \
    -v "$PWD/device:/bench/dev:ro" -v "$OUT:/out" \
    --entrypoint python "$IMG" /bench/dev/bench_handshake.py \
    --outdir /out --label "$3" --n 200 --pkts 500
  rc=$?
  if [ $rc -ne 0 ]; then
    echo "!!! exit code $rc (137 = het RAM / OOM-killed)"
    echo "$3,$1,$2,,,FAILED,$rc,,," >> "$OUT/failed.csv"
  fi
}

run 2.0   512m "2cpu-512m"
run 1.0   256m "1cpu-256m"
run 0.5   128m "0.5cpu-128m"
run 0.25  64m  "0.25cpu-64m"
run 0.1   64m  "0.1cpu-64m"
run 0.25  32m  "0.25cpu-32m"