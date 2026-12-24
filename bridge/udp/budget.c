// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "bridge/udp/budget.h"
#include "bridge/udp/reply/downlink.h"
#include "bpf2socks.h"

#include <errno.h>
#include <sys/eventfd.h>
#include <unistd.h>

/* The bridge owns all eventfds from before thread creation until after the
 * last join. A concurrent release may still be writing as a worker exits. */
int bpf2socks_udp_budget_init(struct bpf2socks_udp_budget *budget, size_t cap_bytes, uint32_t workers) {
    if (!budget || workers > BPF2SOCKS_MAX_WORKER_COUNT) {
        errno = EINVAL;
        return -1;
    }
    budget->cap_bytes = cap_bytes;
    atomic_init(&budget->used_bytes, 0U);
    atomic_init(&budget->peak_bytes, 0U);
    atomic_init(&budget->waiting_workers, 0U);
    atomic_init(&budget->waiting_gro_workers, 0U);
    for (uint32_t i = 0; i < BPF2SOCKS_MAX_WORKER_COUNT; ++i) budget->wake_fds[i] = -1;
    for (uint32_t i = 0; i < workers; ++i) {
        budget->wake_fds[i] = eventfd(0U, EFD_NONBLOCK | EFD_CLOEXEC);
        if (budget->wake_fds[i] < 0) {
            int saved = errno;
            bpf2socks_udp_budget_destroy(budget);
            errno = saved;
            return -1;
        }
    }
    return 0;
}

void bpf2socks_udp_budget_destroy(struct bpf2socks_udp_budget *budget) {
    for (uint32_t i = 0; i < BPF2SOCKS_MAX_WORKER_COUNT; ++i) {
        if (budget->wake_fds[i] >= 0) close(budget->wake_fds[i]);
        budget->wake_fds[i] = -1;
    }
}

/* Register before re-checking the budget so a concurrent release cannot be missed. */
void bpf2socks_udp_budget_wait(struct bpf2socks_udp_budget *budget, uint32_t worker_id, bool gro) {
    if (worker_id >= BPF2SOCKS_MAX_WORKER_COUNT) return;
    atomic_uint *workers = gro ? &budget->waiting_gro_workers : &budget->waiting_workers;
    atomic_fetch_or_explicit(workers, 1U << worker_id, memory_order_seq_cst);
}

static unsigned take_waiters(atomic_uint *workers, size_t available, bool gro) {
    if (!atomic_load_explicit(workers, memory_order_seq_cst) ||
        available < bpf2socks_udp_downlink_slot_size(gro)) return 0U;
    return atomic_exchange_explicit(workers, 0U, memory_order_acq_rel);
}

static void wake_pending_budget_waiters(struct bpf2socks_udp_budget *budget, size_t available) {
    unsigned waiters = take_waiters(&budget->waiting_workers, available, false);
    waiters |= take_waiters(&budget->waiting_gro_workers, available, true);
    for (uint32_t i = 0U; waiters != 0U && i < BPF2SOCKS_MAX_WORKER_COUNT; ++i) {
        if ((waiters & (1U << i)) == 0U) continue;
        waiters &= ~(1U << i);
        int fd = budget->wake_fds[i];
        if (fd < 0) continue;
        uint64_t one = 1U;
        ssize_t result;
        do {
            result = write(fd, &one, sizeof(one));
        } while (result < 0 && errno == EINTR);
    }
}

static void update_pending_budget_peak(struct bpf2socks_udp_budget *budget, size_t used_bytes) {
    size_t peak = atomic_load_explicit(&budget->peak_bytes, memory_order_relaxed);
    while (peak < used_bytes &&
        !atomic_compare_exchange_weak_explicit(
            &budget->peak_bytes,
            &peak,
            used_bytes,
            memory_order_relaxed,
            memory_order_relaxed)) {
    }
}

int bpf2socks_udp_budget_reserve(struct bpf2socks_udp_budget *budget, size_t bytes) {
    if (budget == NULL) {
        errno = EINVAL;
        return -1;
    }
    size_t used = atomic_load_explicit(&budget->used_bytes, memory_order_seq_cst);
    for (;;) {
        if (bytes > budget->cap_bytes || used > budget->cap_bytes - bytes) {
            errno = ENOBUFS;
            return -1;
        }
        size_t next = used + bytes;
        if (atomic_compare_exchange_weak_explicit(
                &budget->used_bytes,
                &used,
                next,
                memory_order_acq_rel,
                memory_order_relaxed)) {
            update_pending_budget_peak(budget, next);
            return 0;
        }
    }
}

int bpf2socks_udp_budget_release(struct bpf2socks_udp_budget *budget, size_t bytes) {
    if (budget == NULL) {
        errno = EINVAL;
        return -1;
    }
    size_t used = atomic_load_explicit(&budget->used_bytes, memory_order_relaxed);
    for (;;) {
        if (bytes > used) {
            errno = ERANGE;
            return -1;
        }
        if (atomic_compare_exchange_weak_explicit(
                &budget->used_bytes,
                &used,
                used - bytes,
                memory_order_seq_cst,
                memory_order_relaxed)) {
            wake_pending_budget_waiters(budget, budget->cap_bytes - (used - bytes));
            return 0;
        }
    }
}

size_t bpf2socks_udp_budget_used(const struct bpf2socks_udp_budget *budget) {
    return budget == NULL ? 0U : atomic_load_explicit(&budget->used_bytes, memory_order_seq_cst);
}

size_t bpf2socks_udp_budget_peak(const struct bpf2socks_udp_budget *budget) {
    return budget == NULL ? 0U : atomic_load_explicit(&budget->peak_bytes, memory_order_relaxed);
}
