// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "fastpath/maps.h"
#include "bpf/syscall.h"
#include "core/token.h"

#include <errno.h>
#include <string.h>
#include <unistd.h>

static int take_atomic(int fd, const struct bpf2socks_token_key *key,
    struct bpf2socks_original_dst *out, bool *delete_failed) {
    *delete_failed = false;
    return bpf2socks_bpf_map_lookup_and_delete(fd, key, out);
}

bpf2socks_take_fn bpf2socks_select_tcp_take(void) {
    struct bpf2socks_token_key key = {0};
    struct bpf2socks_original_dst value = {.uid = 42}, out;
    int fd = bpf2socks_bpf_map_create(BPF_MAP_TYPE_LRU_HASH, sizeof(key), sizeof(value), 1, 0);
    if (fd < 0) return bpf2socks_token_take;
    bool atomic = bpf2socks_bpf_map_update(fd, &key, &value) == 0 &&
        bpf2socks_bpf_map_lookup_and_delete(fd, &key, &out) == 0 && out.uid == value.uid &&
        bpf2socks_bpf_map_lookup(fd, &key, &out) < 0 && errno == ENOENT;
    close(fd);
    return atomic ? take_atomic : bpf2socks_token_take;
}

/* Support is per map type. Never place probe entries in a policy map. */
static bool can_batch(enum bpf_map_type type, size_t key_size, size_t value_size, uint32_t flags) {
    int fd = bpf2socks_bpf_map_create(type, key_size, value_size, 1, flags);
    if (fd < 0) return false;
    struct bpf2socks_lpm6_key key = {0};
    uint32_t value = 1;
    bool supported = bpf2socks_bpf_map_update_batch(fd, &key, &value, 1) == 0;
    close(fd);
    return supported;
}

static int write_uids(int fd, const uint32_t *keys, size_t count, uint32_t value, bool batch) {
    if (!batch) {
        for (size_t i = 0; i < count; ++i) {
            if (bpf2socks_bpf_map_update(fd, keys + i, &value) < 0) return -1;
        }
        return 0;
    }
    uint32_t values[BPF2SOCKS_MAP_BATCH];
    for (size_t i = 0; i < BPF2SOCKS_MAP_BATCH; ++i) values[i] = value;
    while (count) {
        size_t n = count < BPF2SOCKS_MAP_BATCH ? count : BPF2SOCKS_MAP_BATCH;
        if (bpf2socks_bpf_map_update_batch(fd, keys, values, n) < 0) return -1;
        count -= n;
        keys += n;
    }
    return 0;
}

int bpf2socks_write_uids(int fd, const struct bpf2socks_policy_config *policy) {
    if (fd < 0 || !policy || policy->uid_count > BPF2SOCKS_MAX_UIDS ||
        policy->bypass_uid_count > BPF2SOCKS_MAX_UIDS) {
        errno = EINVAL;
        return -1;
    }
    bool batch = policy->uid_count + policy->bypass_uid_count >= BPF2SOCKS_MAP_BATCH &&
        can_batch(BPF_MAP_TYPE_HASH, sizeof(uint32_t), sizeof(uint32_t), 0);
    /* Keep the second pass separate: bypass wins on duplicate UIDs. */
    if (write_uids(fd, policy->uids, policy->uid_count, BPF2SOCKS_UID_SELECTED, batch) < 0) return -1;
    return write_uids(fd, policy->bypass_uids, policy->bypass_uid_count, BPF2SOCKS_UID_BYPASS, batch);
}

void bpf2socks_cidr_begin(struct bpf2socks_cidr_writer *writer, int fd, int family, bool bulk) {
    writer->fd = fd;
    writer->key_size = family == AF_INET ? sizeof(struct bpf2socks_lpm4_key) : sizeof(struct bpf2socks_lpm6_key);
    writer->capacity = bulk && can_batch(BPF_MAP_TYPE_LPM_TRIE, writer->key_size, 1, BPF_F_NO_PREALLOC)
        ? BPF2SOCKS_MAP_BATCH : 1;
    writer->count = 0;
}

int bpf2socks_cidr_flush(struct bpf2socks_cidr_writer *writer) {
    if (!writer->count) return 0;
    uint8_t values[BPF2SOCKS_MAP_BATCH];
    memset(values, 1, writer->count);
    if (bpf2socks_bpf_map_update_batch(writer->fd, writer->keys, values, writer->count) < 0) return -1;
    writer->count = 0;
    return 0;
}

/* LPM keys start with a native prefix length followed by network-order bytes.
 * A covering prefix still in this batch is invisible to the kernel lookup. */
static bool covers(const uint8_t *pending, const uint8_t *key) {
    uint32_t bits, length;
    memcpy(&bits, pending, sizeof(bits));
    memcpy(&length, key, sizeof(length));
    if (bits > length) return false;
    pending += sizeof(bits);
    key += sizeof(length);
    if (memcmp(pending, key, bits / 8) != 0) return false;
    unsigned int tail = bits % 8;
    return !tail || (pending[bits / 8] >> (8 - tail)) == (key[bits / 8] >> (8 - tail));
}

int bpf2socks_cidr_append(struct bpf2socks_cidr_writer *writer, const void *key) {
    uint8_t value = 1;
    if (bpf2socks_bpf_map_lookup(writer->fd, key, &value) == 0) return 0;
    if (errno != ENOENT) return -1;
    if (writer->capacity == 1) return bpf2socks_bpf_map_update(writer->fd, key, &value);
    for (unsigned int i = 0; i < writer->count; ++i) {
        if (covers(writer->keys + i * writer->key_size, key)) return 0;
    }
    memcpy(writer->keys + writer->count * writer->key_size, key, writer->key_size);
    if (++writer->count == writer->capacity) return bpf2socks_cidr_flush(writer);
    return 0;
}
