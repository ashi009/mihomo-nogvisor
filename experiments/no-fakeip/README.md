# Build Mihomo without Fake IP DNS

| ARM64 release binary | Native at fc637ae | With real-dns.patch | Saved |
| --- | ---: | ---: | ---: |
| Raw bytes | 43,581,566 | 43,450,494 | 131,072 |
| gzip -9 bytes (Python gzip) | 15,745,253 | 15,721,833 | 23,420 |

The optional patch removes the Fake IP pools, DNS answer generator, filter
parser and pool persistence from the executable. An explicit
`dns.enhanced-mode: fake-ip` fails config validation. The router template
selects that mode when its base has no `cn-domain` provider. The
`fake-ip-range` setting still supplies the TUN interface prefix in real-IP
mode. Normal DNS, redir-host, nftables and the original TCP/UDP inbounds
are available in both builds.

On the AX6000, the 13 real-IP forwarding checks from
[the TCP/UDP harness](https://github.com/ashi009/mihomo-nogvisor/blob/de6889bd12c70d3e1303e198e2c850416fbb714e/experiments/tc-tproxy/network.py)
passed in isolated network namespaces. Median captured TCP echo was 801.8
Mbit/s over five connections, compared with 802.5 in the previous native
run. The corresponding bypass medians were 1124.2 and 1119.8 Mbit/s.

Reproduce from the repository root. Building with the base worktree pins
the version string embedded by the release script for both binaries.

```sh
export GOTOOLCHAIN=go1.26.10 GOARCH=arm64
repo=$PWD
work=$(mktemp -d)
git worktree add --detach "$work/base" fc637ae73935
"$work/base/scripts/prepare-native.sh" "$work/source"
set -- "$work"/source/mihomo-*
src=$1
"$work/base/scripts/build-native.sh" "$src" "$work/baseline"
git -C "$src" apply "$repo/experiments/no-fakeip/real-dns.patch"
"$work/base/scripts/build-native.sh" "$src" "$work/mihomo"
git worktree remove "$work/base"
python3 - "$work" <<'PY'
import gzip, sys
from pathlib import Path
for name in ('baseline', 'mihomo'):
    data = (Path(sys.argv[1]) / name).read_bytes()
    print(name, len(data), len(gzip.compress(data, compresslevel=9, mtime=0)))
PY
```
