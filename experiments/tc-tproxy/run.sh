#!/bin/sh
set -eu
lab=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
repo=$(cd "$lab/../.." && pwd)
build=$(cd "$1" && pwd)
shift
jsonnet -J "$repo/config" "$repo/tests/linux/capture.jsonnet" >"$build/capture.json"
run_variant() {
  variant=$1
  shift
  docker run --rm --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN --cap-add BPF --cap-add PERFMON \
    --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 -e LAB_LOG="${LAB_LOG:-warning}" \
    -v "$build/$variant:/build/$variant:ro" -v "$build/capture.json:/build/capture.json:ro" \
    -v "$lab:/lab:ro" "$@" mihomo-native-test:local python3 /lab/network.py "$variant" \
    >"$build/$variant.log" 2>&1 || { tail -40 "$build/$variant.log"; exit 1; }
  tail -4 "$build/$variant.log"
}
for variant in "$@"; do
  case "$variant" in
    tun|nft|tc) run_variant "$variant" ;;
    tc-system) run_variant "$variant" -v "$build/loader:/build/loader:ro" \
      -v "$build/classify.o:/build/classify.o:ro" -v "$build/libbpf.so.1:/usr/lib/libbpf.so.1:ro" ;;
    *) exit 2 ;;
  esac
done
