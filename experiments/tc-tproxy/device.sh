#!/bin/sh
# Run one variant from a staged directory on a Linux router with ip netns.
set -eu
lab=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
build=$(cd "$1" && pwd)
variant=$2
case "$variant" in tun|tc|nft|tc-system) ;; *) exit 2;; esac
outer=mh-test-router-$$
loaded=''
made=0
cleanup() {
    if [ "$made" = 1 ]; then ip netns del "$outer"; fi
    for module in $loaded; do
        i=0
        while ! rmmod "$module" 2>/dev/null; do
            i=$((i+1))
            [ "$i" -lt 5 ] || { echo "module still referenced: $module" >&2; break; }
            sleep 1
        done
    done
}
trap cleanup EXIT
for module in veth nf_tproxy_ipv4 nf_tproxy_ipv6 nft_tproxy; do
    [ "$variant" != tun ] || [ "$module" = veth ] || continue
    if [ ! -d "/sys/module/$module" ]; then
        insmod "$build/modules/lib/modules/$(uname -r)/$module.ko"
        loaded="$module $loaded"
    fi
done
ip netns add "$outer"
made=1
export MH_LAB_BUILD="$build" MH_LAB_NS_PREFIX="$outer-" TMPDIR="$build/tmp"
mkdir -p "$TMPDIR"
ip netns exec "$outer" sh -ec '
    test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
    ip link set lo up
    sysctl -qw net.ipv4.ip_forward=1
    exec python3 "$1/network.py" "$2"
' sh "$lab" "$variant"
