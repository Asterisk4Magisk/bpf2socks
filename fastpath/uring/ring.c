// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "fastpath/uring/ring.h"
#include "bridge/udp/packet.h"

#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Only the three operations used by the relay. No SQPOLL thread and no
 * dependence on liburing in the Android or Linux builds. */
#define BUFFER_GROUP 1U
#define RING_ENTRIES 256U
#define RING_PTR(p) ((uint64_t)(uintptr_t)(p))
#define RING_WORD(r, offset) ((unsigned int *)((r)->mapped + (offset)))

static int cancel(struct bpf2socks_ring *r, uint64_t tag, unsigned int flags) {
    struct io_uring_sync_cancel_reg request = {
        .addr = tag, .flags = flags, .timeout = {.tv_sec = 1},
    };
    int result;
    do {
        result = syscall(__NR_io_uring_register, r->fd, IORING_REGISTER_SYNC_CANCEL, &request, 1);
    } while (result < 0 && errno == EINTR);
    return result >= 0 || errno == ENOENT ? 0 : -1;
}

int bpf2socks_ring_cancel(struct bpf2socks_ring *r, uint64_t tag) {
    return cancel(r, tag, 0);
}

int bpf2socks_ring_cancel_all(struct bpf2socks_ring *r) {
    return cancel(r, 0, IORING_ASYNC_CANCEL_ANY | IORING_ASYNC_CANCEL_ALL);
}

void bpf2socks_ring_destroy(struct bpf2socks_ring *r) {
    if (r->fd < 0) return;
    if (r->buffers) {
        (void)bpf2socks_ring_cancel_all(r);
        struct io_uring_buf_reg reg = {.bgid = BUFFER_GROUP};
        (void)syscall(__NR_io_uring_register, r->fd, IORING_UNREGISTER_PBUF_RING, &reg, 1);
    }
    if (r->sqes && r->sqes != MAP_FAILED) munmap(r->sqes, r->params.sq_entries * sizeof(*r->sqes));
    if (r->mapped && r->mapped != MAP_FAILED) munmap(r->mapped, r->mapped_size);
    close(r->fd);
    if (r->buffers) munmap(r->buffers, getpagesize());
    free(r->data);
    r->fd = -1;
}

int bpf2socks_ring_create(struct bpf2socks_ring *r, unsigned int slots) {
    memset(r, 0, sizeof(*r));
    struct io_uring_params *p = &r->params;
    p->flags = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN;
    r->fd = syscall(__NR_io_uring_setup, RING_ENTRIES, p);
    if (r->fd < 0) return -1;
    unsigned int required = IORING_FEAT_SINGLE_MMAP | IORING_FEAT_EXT_ARG | IORING_FEAT_NODROP;
    if ((p->features & required) != required) {
        errno = EOPNOTSUPP;
        goto fail;
    }
    size_t sq = p->sq_off.array + p->sq_entries * sizeof(unsigned int);
    size_t cq = p->cq_off.cqes + p->cq_entries * sizeof(struct io_uring_cqe);
    r->mapped_size = sq > cq ? sq : cq;
    r->mapped = mmap(NULL, r->mapped_size, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, IORING_OFF_SQ_RING);
    if (r->mapped == MAP_FAILED) goto fail;
    r->sqes = mmap(NULL, p->sq_entries * sizeof(*r->sqes), PROT_READ | PROT_WRITE,
        MAP_SHARED, r->fd, IORING_OFF_SQES);
    if (r->sqes == MAP_FAILED) goto fail;
    r->data = malloc((size_t)slots * BPF2SOCKS_UDP_BUFFER_SIZE);
    if (!r->data) goto fail;

    /* The descriptor ring must be page aligned and have a power-of-two capacity.
     * Only slots backed by a downlink reservation are actually published. */
    _Static_assert(sizeof(struct io_uring_buf) * BPF2SOCKS_UDP_MAX_BATCH <= 4096, "buffer ring page");
    void *page = mmap(NULL, getpagesize(), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) goto fail;
    struct io_uring_buf_reg reg = {.ring_addr = RING_PTR(page),
        .ring_entries = BPF2SOCKS_UDP_MAX_BATCH, .bgid = BUFFER_GROUP};
    if (syscall(__NR_io_uring_register, r->fd, IORING_REGISTER_PBUF_RING, &reg, 1) < 0) {
        munmap(page, getpagesize());
        goto fail;
    }
    r->buffers = page;
    return 0;

fail: {
    int saved = errno;
    bpf2socks_ring_destroy(r);
    errno = saved;
    return -1;
}
}

uint8_t *bpf2socks_ring_buffer(struct bpf2socks_ring *r, unsigned int id) {
    return r->data + (size_t)id * BPF2SOCKS_UDP_BUFFER_SIZE;
}

void bpf2socks_ring_provide(struct bpf2socks_ring *r, unsigned int id) {
    unsigned short tail = r->buffers->tail;
    struct io_uring_buf *buf = &r->buffers->bufs[tail % BPF2SOCKS_UDP_MAX_BATCH];
    /* The first descriptor's reserved word aliases the published tail. */
    buf->addr = RING_PTR(bpf2socks_ring_buffer(r, id));
    buf->len = BPF2SOCKS_UDP_BUFFER_SIZE;
    buf->bid = (uint16_t)id;
    __atomic_store_n(&r->buffers->tail, (unsigned short)(tail + 1), __ATOMIC_RELEASE);
}

static int submit(struct bpf2socks_ring *r, const struct io_uring_sqe *request) {
    const struct io_sqring_offsets *sq = &r->params.sq_off;
    unsigned int *tail = RING_WORD(r, sq->tail);
    unsigned int index = *tail & *RING_WORD(r, sq->ring_mask);
    r->sqes[index] = *request;
    RING_WORD(r, sq->array)[index] = index;
    __atomic_store_n(tail, *tail + 1, __ATOMIC_RELEASE);
    int result;
    do {
        result = syscall(__NR_io_uring_enter, r->fd, 1, 0, 0, NULL, 0);
    } while (result < 0 && errno == EINTR);
    if (result == 1) return 0;
    /* No SQPOLL: an unconsumed request must not escape into the next submit. */
    __atomic_store_n(tail, *RING_WORD(r, sq->head), __ATOMIC_RELEASE);
    if (result == 0) errno = EIO;
    return -1;
}

int bpf2socks_ring_recv(struct bpf2socks_ring *r, int fd, uint64_t tag) {
    struct io_uring_sqe request = {
        .opcode = IORING_OP_RECV, .fd = fd, .user_data = tag,
        .flags = IOSQE_BUFFER_SELECT, .buf_group = BUFFER_GROUP, .ioprio = IORING_RECV_MULTISHOT,
    };
    return submit(r, &request);
}

/* The published tail and the kernel's consumer head wrap at 16 bits. */
int bpf2socks_ring_available(struct bpf2socks_ring *r) {
    struct io_uring_buf_status status = {.buf_group = BUFFER_GROUP};
    if (syscall(__NR_io_uring_register, r->fd, IORING_REGISTER_PBUF_STATUS, &status, 1) < 0) return -1;
    return (uint16_t)(r->buffers->tail - status.head);
}

/* Once all requests are cancelled, only completed receives can remain.
 * GETEVENTS also moves deferred and overflow entries into the visible CQ. */
int bpf2socks_ring_drain_pending(struct bpf2socks_ring *r) {
    const struct io_cqring_offsets *cq = &r->params.cq_off;
    if (*RING_WORD(r, cq->head) != __atomic_load_n(RING_WORD(r, cq->tail), __ATOMIC_ACQUIRE)) return 1;
    if (syscall(__NR_io_uring_enter, r->fd, 0, 0, IORING_ENTER_GETEVENTS, NULL, 0) < 0) return -1;
    return *RING_WORD(r, cq->head) != __atomic_load_n(RING_WORD(r, cq->tail), __ATOMIC_ACQUIRE);
}

int bpf2socks_ring_wait(struct bpf2socks_ring *r, int epoll_fd, int timeout) {
    /* Keep the existing epoll set for listeners, stop, budget and owner events.
     * DEFER_TASKRUN requires this same issuer to enter with GETEVENTS. */
    if (!r->polling) {
        struct io_uring_sqe poll = {.opcode = IORING_OP_POLL_ADD, .fd = epoll_fd, .poll_events = POLLIN};
        if (submit(r, &poll) < 0) return -1;
        r->polling = true;
    }
    struct __kernel_timespec ts = {.tv_sec = timeout / 1000, .tv_nsec = (timeout % 1000) * 1000000L};
    struct io_uring_getevents_arg arg = {.ts = timeout < 0 ? 0 : RING_PTR(&ts)};
    int result = syscall(__NR_io_uring_enter, r->fd, 0, timeout ? 1 : 0,
        IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG, &arg, sizeof(arg));
    return result < 0 && errno != ETIME ? -1 : 0;
}

bool bpf2socks_ring_pop(struct bpf2socks_ring *r, struct io_uring_cqe *out) {
    const struct io_cqring_offsets *cq = &r->params.cq_off;
    unsigned int *head = RING_WORD(r, cq->head);
    if (*head == __atomic_load_n(RING_WORD(r, cq->tail), __ATOMIC_ACQUIRE)) return false;
    struct io_uring_cqe *entries = (void *)(r->mapped + cq->cqes);
    *out = entries[*head & *RING_WORD(r, cq->ring_mask)];
    __atomic_store_n(head, *head + 1, __ATOMIC_RELEASE);
    if (!out->user_data) r->polling = false;
    return true;
}
