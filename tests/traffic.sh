#!/bin/bash
# Run only as sudo unshare --net bash tests/traffic.sh in a disposable CI VM.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
host=$(readlink /proc/1/ns/net)
self=$(readlink /proc/self/ns/net)
[[ "$EUID" = 0 && "$self" != "$host" ]]
[[ $(ip -o link show | awk -F': ' '{print $2}') = lo ]]
unshare --net sleep 60 &
client=$!
trap 'kill "$client" 2>/dev/null || true' EXIT
for _ in {1..50}; do
    other=$(readlink "/proc/$client/ns/net")
    [[ "$other" != "$self" ]] && break
    sleep .05
done
[[ "$other" != "$self" && "$other" != "$host" ]]
peer=(nsenter --net="/proc/$client/ns/net")
[[ $("${peer[@]}" ip -o link show | awk -F': ' '{print $2}') = lo ]]
ip link add testwan type veth peer name testpc
ip link set testpc netns "$client"
ip addr add 192.0.2.1/24 dev testwan
ip link set testwan up
"${peer[@]}" ip link set testpc up
for n in 2 3 4; do
    "${peer[@]}" ip addr add "192.0.2.$n/24" dev testpc
done
IPBK_TRAFFIC_TEST="$client" ./ipbk.test -test.run '^TestIsolatedTraffic$' -test.v | tee traffic.log
grep -q '^--- PASS: TestIsolatedTraffic' traffic.log
