// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "bpf/policy/keys.h"
#include "bpf/syscall.h"
#include "bpf2socks.h"
#include "core/log.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

void bpf2socks_policy_keys_free(struct bpf2socks_policy_keys *set) {
    free(set->keys);
    set->keys = NULL;
    set->count = set->capacity = 0U;
}

static uint8_t *key_at(const struct bpf2socks_policy_keys *set, size_t i) {
    return set->keys + i * set->key_size;
}

static bool find_key(const struct bpf2socks_policy_keys *set, const void *key, size_t *index) {
    size_t lo = 0, hi = set->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int cmp = memcmp(key_at(set, mid), key, set->key_size);
        if (cmp == 0) {
            *index = mid;
            return true;
        }
        if (cmp < 0) lo = mid + 1;
        else hi = mid;
    }
    *index = lo;
    return false;
}

bool bpf2socks_policy_keys_contains(const struct bpf2socks_policy_keys *set, const void *key) {
    size_t index;
    return find_key(set, key, &index);
}

int bpf2socks_policy_keys_add(struct bpf2socks_policy_keys *set, const void *key) {
    size_t index;
    if (find_key(set, key, &index)) return 0;
    if (set->count == set->capacity) {
        size_t capacity = set->capacity ? set->capacity * 2U : 16U;
        uint8_t *keys = realloc(set->keys, capacity * set->key_size);
        if (!keys) return -1;
        set->keys = keys;
        set->capacity = capacity;
    }
    uint8_t *slot = key_at(set, index);
    memmove(slot + set->key_size, slot, (set->count - index) * set->key_size);
    memcpy(slot, key, set->key_size);
    ++set->count;
    return 0;
}

static int remove_key(int fd, const void *key) {
    if (bpf2socks_bpf_map_delete(fd, key) == 0 || errno == ENOENT) return 0;
    return -1;
}

/* The watcher is the sole writer. Finish enumeration before changing the map.
 * Add first where possible, trading one stale entry at a time only when full. */
int bpf2socks_policy_keys_sync(int fd, const struct bpf2socks_policy_keys *desired, size_t limit) {
    const size_t size = desired->key_size;
    uint8_t key[sizeof(struct bpf2socks_lpm6_key)], next[sizeof(key)];
    if (!size || size > sizeof(key) || desired->count > limit) {
        errno = E2BIG;
        return -1;
    }
    uint8_t *stale = malloc(limit * size);
    bool *present = calloc(limit, sizeof(*present));
    int result = -1;
    if (!stale || !present) goto done;
    size_t count = 0, stale_count = 0;
    while (bpf2socks_bpf_map_next_key(fd, count ? key : NULL, next) == 0) {
        if (++count > limit) {
            errno = EOVERFLOW;
            goto done;
        }
        size_t index;
        if (find_key(desired, next, &index)) present[index] = true;
        else memcpy(stale + stale_count++ * size, next, size);
        memcpy(key, next, size);
    }
    if (errno != ENOENT) goto done;

    uint8_t value = 1U;
    size_t removed = 0, first = desired->count;
    /* Descending order publishes the all-zero network READY key last. */
    while (first > 0) {
        size_t i = first - 1;
        if (!present[i]) {
            if (count == limit) {
                if (removed == stale_count) {
                    errno = EOVERFLOW;
                    goto rollback;
                }
                if (remove_key(fd, stale + removed * size) < 0) goto rollback;
                ++removed;
                --count;
            }
            if (bpf2socks_bpf_map_update(fd, key_at(desired, i), &value) < 0) goto rollback;
            ++count;
        }
        first = i;
    }
    while (removed < stale_count) {
        if (remove_key(fd, stale + removed * size) < 0) goto rollback;
        ++removed;
    }
    result = 0;
    goto done;

rollback: {
    int saved = errno;
    bool failed = false;
    for (size_t i = first; i < desired->count; ++i) {
        if (!present[i] && remove_key(fd, key_at(desired, i)) < 0) failed = true;
    }
    for (size_t i = 0; i < removed; ++i) {
        if (bpf2socks_bpf_map_update(fd, stale + i * size, &value) < 0) failed = true;
    }
    if (failed) bpf2socks_log("policy map rollback incomplete");
    errno = saved;
}
done: {
    int saved = errno;
    free(present);
    free(stale);
    errno = saved;
    return result;
}
}
