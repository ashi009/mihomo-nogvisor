// SPDX-License-Identifier: GPL-2.0
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static void fail(const char *message)
{
    perror(message);
    exit(EXIT_FAILURE);
}

static void inherit(const char *name, int fd)
{
    char number[32];
    if (fd < 0 || fcntl(fd, F_SETFD, 0) < 0)
        fail(name);
    snprintf(number, sizeof(number), "%d", fd);
    if (setenv(name, number, 1))
        fail(name);
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: %s INTERFACE CLASSIFIER.o MIHOMO [ARGS...]\n", argv[0]);
        return 2;
    }
    unsigned int iface = if_nametoindex(argv[1]);
    if (!iface)
        fail("LAN interface");
    struct bpf_object *obj = bpf_object__open_file(argv[2], NULL);
    if (!obj)
        fail("open classifier");
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "classify");
    if (!prog)
        fail("find classifier");
    if (bpf_program__set_expected_attach_type(prog, BPF_TCX_INGRESS) ||
        bpf_object__load(obj))
        fail("load classifier");
    struct bpf_link *link = bpf_program__attach_tcx(prog, iface, NULL);
    if (!link)
        fail("attach TCX ingress");
    inherit("MH_LAB_MAP_FD", bpf_object__find_map_fd_by_name(obj, "mh_dns4"));
    inherit("MH_LAB_LINK_FD", bpf_link__fd(link));
    execv(argv[3], &argv[3]);
    fail("exec Mihomo");
}
