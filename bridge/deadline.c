// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "bridge/internal.h"

#include <limits.h>

void bpf2socks_deadline_note(uint64_t *next_deadline_ms, uint64_t deadline_ms) {
    if (next_deadline_ms != NULL && deadline_ms < *next_deadline_ms) *next_deadline_ms = deadline_ms;
}

/* epoll_wait() timeout until the deadline; -1 (no wakeup) without one. */
int bpf2socks_deadline_wait_timeout(uint64_t next_deadline_ms, uint64_t now_ms, bool debug_stats) {
    int cap = debug_stats ? BPF2SOCKS_WORKER_TIMED_WAIT_MILLISECONDS : -1;
    if (next_deadline_ms == BPF2SOCKS_NO_DEADLINE) return cap;
    if (now_ms == 0U) return BPF2SOCKS_WORKER_TIMED_WAIT_MILLISECONDS;
    if (next_deadline_ms <= now_ms) return 0;
    uint64_t remaining = next_deadline_ms - now_ms;
    int limit = debug_stats ? cap : INT_MAX;
    return remaining > (uint64_t)limit ? limit : (int)remaining;
}
