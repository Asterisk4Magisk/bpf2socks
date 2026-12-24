// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BPF_POLICY_POLICY_H
#define BPF2SOCKS_BPF_POLICY_POLICY_H

#include "bpf2socks.h"

#include <stddef.h>

struct bpf2socks_bpf_runtime;

int bpf2socks_policy_load_cidr_file(int map_fd, const char *path, int expected_family);
int bpf2socks_policy_load_cidr_list(int map_fd, const char cidrs[][BPF2SOCKS_MAX_CIDR_TEXT_LEN], size_t count, int expected_family);

int bpf2socks_interface_policy_start(
    const struct bpf2socks_policy_config *policy,
    struct bpf2socks_bpf_runtime *runtime);
void bpf2socks_interface_policy_stop(struct bpf2socks_bpf_runtime *runtime);
int bpf2socks_network_selection_start(struct bpf2socks_bpf_runtime *runtime);
void bpf2socks_network_selection_stop(struct bpf2socks_bpf_runtime *runtime);

#endif
