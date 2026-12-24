// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BPF_POLICY_KEYS_H
#define BPF2SOCKS_BPF_POLICY_KEYS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Sorted exact keys for presence maps. LPM lookups cannot test exact membership. */
struct bpf2socks_policy_keys {
    uint8_t *keys;
    size_t key_size;
    size_t count;
    size_t capacity;
};

void bpf2socks_policy_keys_free(struct bpf2socks_policy_keys *set);
bool bpf2socks_policy_keys_contains(const struct bpf2socks_policy_keys *set, const void *key);
int bpf2socks_policy_keys_add(struct bpf2socks_policy_keys *set, const void *key);
int bpf2socks_policy_keys_sync(int fd, const struct bpf2socks_policy_keys *desired, size_t limit);

#endif
