// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_FASTPATH_PLAN_H
#define BPF2SOCKS_FASTPATH_PLAN_H

#include <stdbool.h>

struct bpf2socks_runtime_config;
struct bpf2socks_token_key;
struct bpf2socks_original_dst;
struct mmsghdr;

typedef int (*bpf2socks_take_fn)(int, const struct bpf2socks_token_key *,
    struct bpf2socks_original_dst *, bool *);
typedef int (*bpf2socks_send_fn)(int, struct mmsghdr *, unsigned int, int);

/* Built once by --start before publishing any maps or launching workers. */
struct bpf2socks_fastpath {
    bpf2socks_take_fn take_tcp;
    bpf2socks_send_fn send4;
    bpf2socks_send_fn send6;
    bool gro4;
    bool gro6;
    bool uring;
};

int bpf2socks_plain_send(int fd, struct mmsghdr *vec, unsigned int count, int flags);
void bpf2socks_fastpath_select(struct bpf2socks_runtime_config *config);

#endif
