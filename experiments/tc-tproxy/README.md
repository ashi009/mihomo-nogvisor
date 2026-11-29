# Real-IP capture on the Redmi AX6000

Replacing Mihomo's TUN inbound with its existing TPROXY listener saved 960 KiB
in the ARM64 binary. With the router's installed libbpf loading a TCX classifier,
the saving was 951 KiB including the launcher and BPF object. Forwarding the
captured TCP stream through either TPROXY backend took about the same time.

| IPv4 ingress | Raw bytes | gzip bytes | Direct Mbit/s | Captured Mbit/s |
| --- | ---: | ---: | ---: | ---: |
| Shipping TUN + nftables | 43,581,566 | 15,745,253 | 1,119.8 | 802.5 |
| TPROXY + nftables | 42,598,526 | 15,402,444 | 1,117.9 | 763.5 |
| TPROXY + TCX, Go loader | 43,516,030 | 15,717,540 | 1,083.2 | 748.7 |
| TPROXY + TCX, system libbpf | 42,608,174 | 15,403,705 | 1,079.4 | 762.0 |

Five new connections per cell on the AX6000, 32 MiB per connection in 64 KiB
echo round trips. Rates count one direction. The client, router and echo server
ran on the same SoC in separate network namespaces over veth. These timings
measure that workload; WAN, Wi-Fi and MediaTek hardware flow offload were outside
the test. The sample ranges overlap for the two TPROXY classifiers.
[Individual measurements and artifact hashes](results.json)

All four profiles use fc637ae's pinned sources, native tags, Go 1.26.10,
linux/arm64, CGO disabled and matched release flags. The last row counts the
42,598,526-byte core, 5,688-byte launcher and 3,960-byte object. Gzip totals sum
the individual files at level 9. The target already supplies libbpf 1.6.2.
The table excludes package metadata, shell/nft policy and kernel modules.
The two official TPROXY module APKs together were 9,062 bytes compressed.

## What changed

- Both TPROXY profiles exclude the global and named sing-tun inbound in the
  disposable build tree. In symbol-retaining builds, 33 autoRedirect methods,
  35 System stack methods and 13 Mihomo TUN ListenerHandler methods disappear.
  The 34 linked fakeip package text symbols are still there. Smart, DNS,
  protocols, Tailscale and the existing TPROXY listener keep their build inputs.
- The nftables control uses the shipping DNS answer publisher. The TCX variants
  use that same resolver verdict and expiry to update a 4,096-entry LRU map.
  The ingress program marks matching IPv4 packets. nftables still applies LAN
  scope, CN-IP and UDP exceptions, remembers TCP decisions and hands captured
  traffic to TPROXY. The system launcher passes two FDs across exec; Mihomo owns
  the attachment and map until exit.
- The experiment uses one fixed CN prefix, one LAN, IPv4 and a static nft policy.
  It doesn't replace the shipping provider update, fw4 integration or production
  reload/cleanup code. The size difference measures these experimental profiles;
  a shipping replacement would also have to own those paths.

All four passed the same 13 checks on the device and in the Linux VM. A real
Mihomo DNS response changed the decision for an already-known IP. The selector
changed the result of TCP and UDP connections to port 9443. Tests also cover
CN bypass, the UDP 443 exception, TTL renewal and expiry. DNS data comes from
fixture hosts with ten-second TTLs.

On ImmortalWrt 25.12.0 with kernel 6.12.87, nft TPROXY needed the matching
`kmod-nf-tproxy` and `kmod-nft-tproxy`. With the device's
`net.ipv4.conf.all.src_valid_mark=1`, looking up a marked packet from the LAN
returned EINVAL until table 100 got a throw route for the LAN prefix. The test
loaded modules temporarily and removed them and the namespaces at teardown.
The separate kernel probe also verified miss, capture, direct and expired
decisions via BPF_PROG_TEST_RUN and attached TCX to a private loopback.

## Reproduce

From the repository root, using an ARM64 Linux build environment with libbpf
headers, LLVM, Go, Jsonnet and the repository's native test image:

```sh
work=$(mktemp -d)
lab=$PWD/experiments/tc-tproxy
scripts/prepare-native.sh "$work/source"
clang -O2 -g -target bpfel -I/usr/include/$(cc -dumpmachine) \
  -c "$lab/classify.c" -o "$work/classify.o"
llvm-strip --strip-debug "$work/classify.o"
cc -Os -s "$lab/loader.c" -lbpf -o "$work/loader"
cp -L "$(cc -print-file-name=libbpf.so.1)" "$work/libbpf.so.1"
python3 "$lab/build.py" "$work"/source/mihomo-* "$work"
docker build -t mihomo-native-test:local tests/linux
"$lab/run.sh" "$work" tun nft tc tc-system
```

Use an ARM64 musl toolchain for a launcher that runs on Alpine and OpenWrt.
The measured launcher used Zig cc 0.14.1 targeting aarch64-linux-musl, with
dynamic linking. The measured BPF object used Clang 21 and dae's ARM64
vmlinux header via `-DVMLINUX_HEADER='"vmlinux-arm64.h"'`. The Linux UAPI
header is the default. The test container uses the staged libbpf for the
system variant; the AX6000 uses the library installed on its root filesystem.

For a device run, stage the selected binary, generated capture.json and, for
tc-system, the loader and classify.o. Stage the ABI-matched, authenticated
modules under modules/lib/modules/KERNEL/ in that directory when needed.
With Python 3, ip and nft available, run `device.sh STAGING_DIRECTORY VARIANT`.
The harness creates a private router namespace and temporary LAN/target peers.
