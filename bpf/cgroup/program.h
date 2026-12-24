// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BPF_CGROUP_PROGRAM_H
#define BPF2SOCKS_BPF_CGROUP_PROGRAM_H

#include "bpf/runtime.h"
#include "bpf2socks.h"

#include <linux/bpf.h>
#include <stdbool.h>
#include <stdint.h>

/*
 * Generators of the cgroup sock_addr programs. Each returns a loaded program
 * fd, or -1; the maps the program references come from the runtime.
 */
size_t bpf2socks_cgroup_prog_inline_bypass_uid_count(const struct bpf2socks_policy_config *policy);
int bpf2socks_cgroup_prog_build(
    const struct bpf2socks_runtime_config *config,
    const struct bpf2socks_bpf_runtime *maps,
    enum bpf_attach_type type,
    const char *name,
    bool log_error);
int bpf2socks_cgroup_prog_load_noop(enum bpf_attach_type attach_type, const char *name);

#endif
