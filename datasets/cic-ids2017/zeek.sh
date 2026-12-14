#!/bin/bash
# Turn each downloaded CIC-IDS2017 day (pcap/<Day>-WorkingHours.pcap) into Zeek logs in
# zeek-logs/archive/<n>-<day>/: Module 4's layout for one probe's past runs, so the whole week reads as one
# sensor (CIC had one mirror port) in day order. Same Zeek image and scripts as the lab probes
# (network/config/lab.zeek), so Module 4 reads the same log format it reads from the lab. Usage: bash zeek.sh [monday tuesday ...]   (default: every downloaded day)
#
# Only records between private, link-local or multicast addresses are written (scope.zeek): the twin's
# scope is the victim LAN, as with the lab's internal probes. Internet peers would add thousands of
# external "assets" that no attack path in this dataset goes through (inbound attacks arrive NATed as
# 172.16.0.1), and Module 7 would query NVD for every web site's server banner.
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
IMAGE=zeek/zeek:9.0.2   # same as network/enterprise.clab.yml
DAYS=("$@")
[ ${#DAYS[@]} -eq 0 ] && DAYS=(monday tuesday wednesday thursday friday)

WEEK=(monday tuesday wednesday thursday friday)
for day in "${DAYS[@]}"; do
  n=0; for i in "${!WEEK[@]}"; do [ "${WEEK[$i]}" = "$day" ] && n=$((i + 1)); done
  [ $n -eq 0 ] && { echo "$day: not a capture day (monday..friday)"; exit 1; }
  pcap=$(ls pcap/ 2>/dev/null | grep -i "^${day}-workinghours.pcap$" || true)
  if [ -z "$pcap" ] || [ ! -f "pcap/$pcap.ok" ]; then
    echo "$day: not downloaded yet (or sha256 not checked), skipped"; continue
  fi
  out="zeek-logs/archive/$n-$day"
  if [ -f "$out/.done" ]; then echo "$day: already converted"; continue; fi
  rm -rf "$out.tmp" && mkdir -p "$out.tmp"
  echo "$day: zeek -r $pcap ..."
  docker run --rm --user "$(id -u):$(id -g)" --network none \
    -v "$PWD/pcap:/pcap:ro" -v "$ROOT/network/config:/cfg:ro" -v "$PWD/scope.zeek:/scope.zeek:ro" -v "$PWD/$out.tmp:/out" -w /out \
    "$IMAGE" zeek -C -r "/pcap/$pcap" /cfg/lab.zeek /scope.zeek
  rm -rf "$out" && mv "$out.tmp" "$out" && touch "$out/.done"
  echo "$day: $(wc -l < "$out/conn.log") connections -> $out"
done
