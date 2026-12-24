// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_FASTPATH_URING_RING_H
#define BPF2SOCKS_FASTPATH_URING_RING_H

#include <linux/io_uring.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

/* Single issuer. Only the worker which creates the ring may submit or wait.
 * user_data == 0 is reserved for the epoll readiness notification. */
struct bpf2socks_ring {
    int fd;
    size_t mapped_size;
    uint8_t *mapped;
    struct io_uring_sqe *sqes;
    struct io_uring_params params;
    struct io_uring_buf_ring *buffers;
    uint8_t *data;
    bool polling;
};

int bpf2socks_ring_create(struct bpf2socks_ring *r, unsigned int slots);
void bpf2socks_ring_destroy(struct bpf2socks_ring *r);
uint8_t *bpf2socks_ring_buffer(struct bpf2socks_ring *r, unsigned int id);
void bpf2socks_ring_provide(struct bpf2socks_ring *r, unsigned int id);
int bpf2socks_ring_recv(struct bpf2socks_ring *r, int fd, uint64_t tag);
int bpf2socks_ring_cancel(struct bpf2socks_ring *r, uint64_t tag);
int bpf2socks_ring_cancel_all(struct bpf2socks_ring *r);
int bpf2socks_ring_available(struct bpf2socks_ring *r);
int bpf2socks_ring_drain_pending(struct bpf2socks_ring *r);
int bpf2socks_ring_wait(struct bpf2socks_ring *r, int epoll_fd, int timeout);
bool bpf2socks_ring_pop(struct bpf2socks_ring *r, struct io_uring_cqe *out);

#endif
