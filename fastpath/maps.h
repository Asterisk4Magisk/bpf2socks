// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_FASTPATH_MAPS_H
#define BPF2SOCKS_FASTPATH_MAPS_H

#include "bpf2socks.h"

#define BPF2SOCKS_MAP_BATCH 64U

struct bpf2socks_cidr_writer {
    int fd;
    size_t key_size;
    unsigned int capacity;
    unsigned int count;
    uint8_t keys[BPF2SOCKS_MAP_BATCH * sizeof(struct bpf2socks_lpm6_key)];
};

bpf2socks_take_fn bpf2socks_select_tcp_take(void);
int bpf2socks_write_uids(int fd, const struct bpf2socks_policy_config *policy);
void bpf2socks_cidr_begin(struct bpf2socks_cidr_writer *writer, int fd, int family, bool bulk);
int bpf2socks_cidr_append(struct bpf2socks_cidr_writer *writer, const void *key);
int bpf2socks_cidr_flush(struct bpf2socks_cidr_writer *writer);

#endif
