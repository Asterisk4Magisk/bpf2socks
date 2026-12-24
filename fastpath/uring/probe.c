// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "fastpath/uring/uring.h"
#include "bridge/udp/reply/downlink.h"
#include "core/log.h"
#include "fastpath/uring/ring.h"

#include <arpa/inet.h>
#include <errno.h>
#include <sys/epoll.h>
#include <unistd.h>

/* Check real UDP completions, not just the list of advertised opcodes.
 * Each wait is bounded so a partial vendor implementation cannot stall start. */
static bool receive_pair(struct bpf2socks_ring *ring, int ep, int tx, struct sockaddr_in dest[2]) {
    for (uint8_t i = 0; i < 2; ++i) {
        if (sendto(tx, &i, 1, 0, (void *)&dest[i], sizeof(dest[i])) != 1) return false;
    }
    unsigned int seen = 0;
    for (int i = 0; i < 2; ++i) {
        struct io_uring_cqe c;
        if (bpf2socks_ring_wait(ring, ep, 40) < 0 || !bpf2socks_ring_pop(ring, &c)) return false;
        unsigned int id = c.flags >> IORING_CQE_BUFFER_SHIFT;
        if (c.user_data < 1 || c.user_data > 2 || c.res != 1 || !(c.flags & IORING_CQE_F_MORE) ||
            !(c.flags & IORING_CQE_F_BUFFER) || id >= 8 ||
            *bpf2socks_ring_buffer(ring, id) != c.user_data - 1) return false;
        seen |= 1U << (c.user_data - 1);
        bpf2socks_ring_provide(ring, id);
    }
    return seen == 3;
}

static bool exercise(struct bpf2socks_ring *ring, int ep, int tx, int rx[2]) {
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr_in dest[2] = {local, local};
    socklen_t len = sizeof(local);
    if (ep < 0 || tx < 0 || bind(tx, (void *)&local, len) || getsockname(tx, (void *)&local, &len))
        return false;
    for (int i = 0; i < 8; ++i) bpf2socks_ring_provide(ring, i);
    for (int i = 0; i < 2; ++i) {
        if (rx[i] < 0 || bind(rx[i], (void *)&dest[i], len) ||
            getsockname(rx[i], (void *)&dest[i], &len) || connect(rx[i], (void *)&local, len) ||
            bpf2socks_ring_recv(ring, rx[i], i + 1) < 0) return false;
    }
    struct io_uring_cqe c;
    if (!receive_pair(ring, ep, tx, dest) || !receive_pair(ring, ep, tx, dest) ||
        bpf2socks_ring_cancel(ring, 1) < 0 || bpf2socks_ring_wait(ring, ep, 40) < 0 ||
        !bpf2socks_ring_pop(ring, &c) || c.user_data != 1 || c.res != -ECANCELED ||
        (c.flags & IORING_CQE_F_MORE) || bpf2socks_ring_recv(ring, rx[0], 1) < 0 ||
        !receive_pair(ring, ep, tx, dest)) return false;

    if (bpf2socks_ring_available(ring) != 8) return false;
    struct epoll_event writable = {.events = EPOLLOUT};
    return !epoll_ctl(ep, EPOLL_CTL_ADD, tx, &writable) && !bpf2socks_ring_wait(ring, ep, 40) &&
        bpf2socks_ring_pop(ring, &c) && !c.user_data && c.res > 0;
}

bool bpf2socks_uring_probe(const struct bpf2socks_runtime_config *config) {
    size_t slot = bpf2socks_udp_downlink_slot_size(false);
    if (config->max_udp_pending_bytes < 4 * slot * config->worker_count) return false;
    struct bpf2socks_ring ring;
    if (bpf2socks_ring_create(&ring, 8) < 0) {
        bpf2socks_log("io_uring setup unavailable: errno=%d", errno);
        return false;
    }
    int ep = epoll_create1(EPOLL_CLOEXEC);
    int type = SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK;
    int tx = socket(AF_INET, type, 0);
    int rx[2] = {socket(AF_INET, type, 0), socket(AF_INET, type, 0)};
    bool supported = exercise(&ring, ep, tx, rx);
    if (!supported) bpf2socks_log("io_uring multishot/cancel probe failed");
    bpf2socks_ring_destroy(&ring);
    if (tx >= 0) close(tx);
    if (ep >= 0) close(ep);
    for (int i = 0; i < 2; ++i) if (rx[i] >= 0) close(rx[i]);
    return supported;
}
