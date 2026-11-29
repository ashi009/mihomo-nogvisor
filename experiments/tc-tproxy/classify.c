// SPDX-License-Identifier: GPL-2.0
#ifdef VMLINUX_HEADER
#include VMLINUX_HEADER
#include "bpf_helpers.h"
#else
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#endif

struct decision {
    __u64 expires_ns;
    __u32 mark;
    __u32 padding;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct decision);
} mh_dns4 SEC(".maps");

SEC("classifier")
int classify(struct __sk_buff *skb)
{
    __u32 dst;
    if (skb->protocol != __builtin_bswap16(0x0800))
        return -1;
    if (bpf_skb_load_bytes_relative(skb, 16, &dst, sizeof(dst), BPF_HDR_START_NET))
        return -1;
    const struct decision *d = bpf_map_lookup_elem(&mh_dns4, &dst);
    if (d && bpf_ktime_get_ns() < d->expires_ns)
        skb->mark |= d->mark;
    return -1;
}

char _license[] SEC("license") = "GPL";
