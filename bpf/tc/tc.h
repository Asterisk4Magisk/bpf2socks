// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BPF_TC_TC_H
#define BPF2SOCKS_BPF_TC_TC_H

#include <stdbool.h>

struct bpf2socks_bpf_runtime;
struct bpf2socks_runtime_config;

int bpf2socks_udp6_recovery_start(struct bpf2socks_bpf_runtime *runtime);
int bpf2socks_udp6_recovery_stop(struct bpf2socks_bpf_runtime *runtime);
int bpf2socks_udp6_recovery_cleanup(void);
int bpf2socks_bpf_object_load_tc_programs(
    const struct bpf2socks_runtime_config *config,
    struct bpf2socks_bpf_runtime *runtime,
    bool probe);

#endif
