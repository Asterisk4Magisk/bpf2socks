// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BPF_REUSEPORT_H
#define BPF2SOCKS_BPF_REUSEPORT_H

#include "bpf/runtime.h"

#include <stdint.h>

int bpf2socks_reuseport_probe(const struct bpf2socks_bpf_runtime *runtime);
int bpf2socks_reuseport_register_worker(
    const struct bpf2socks_bpf_runtime *runtime,
    uint32_t worker_id,
    int tcp4_fd,
    int udp4_fd,
    int tcp6_fd,
    int udp6_fd);

#endif
