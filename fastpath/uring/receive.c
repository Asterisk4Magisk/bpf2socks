// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "fastpath/uring/uring.h"
#include "bridge/internal.h"
#include "bridge/protocol/datagram.h"
#include "bridge/udp/budget.h"
#include "bridge/udp/events.h"
#include "bridge/udp/packet.h"
#include "bridge/udp/relay.h"
#include "bridge/udp/reply/downlink.h"
#include "bridge/udp/session.h"
#include "bridge/udp/state.h"
#include "core/log.h"
#include "fastpath/uring/ring.h"

#include <errno.h>
#include <stdlib.h>

struct bpf2socks_uring {
    struct bpf2socks_ring ring;
    unsigned int slots;
    unsigned int withheld;
    unsigned int ids[BPF2SOCKS_UDP_MAX_BATCH];
    bool starved;
    size_t resume_from;
    int ring_error;
    bool draining;
};

/* At most a quarter of the shared budget may be tied up in posted receives.
 * Leave the rest available to DNS, pending handshakes and queued replies. */
void bpf2socks_uring_open(struct bpf2socks_udp_state *state, unsigned int workers) {
    size_t slot = bpf2socks_udp_downlink_slot_size(false);
    size_t slots = state->pending_budget->cap_bytes / (4 * slot * workers);
    if (slots > 2 * state->batch_size) slots = 2 * state->batch_size;
    if (slots > BPF2SOCKS_UDP_MAX_BATCH) slots = BPF2SOCKS_UDP_MAX_BATCH;
    struct bpf2socks_uring *u = calloc(1, sizeof(*u));
    if (!u || !slots || bpf2socks_ring_create(&u->ring, slots) < 0) goto unavailable;
    if (bpf2socks_udp_budget_reserve(state->pending_budget, slots * slot) < 0) {
        bpf2socks_ring_destroy(&u->ring);
        goto unavailable;
    }
    u->slots = slots;
    for (unsigned int i = 0; i < slots; ++i) bpf2socks_ring_provide(&u->ring, i);
    state->uring = u;
    return;

unavailable:
    bpf2socks_log("UDP worker %u starting with epoll: io_uring allocation failed, errno=%d",
        state->worker_id, errno);
    free(u);
}

void bpf2socks_uring_close(struct bpf2socks_udp_state *state) {
    struct bpf2socks_uring *u = state->uring;
    if (!u) return;
    bpf2socks_ring_destroy(&u->ring);
    bpf2socks_udp_budget_release(state->pending_budget,
        (u->slots - u->withheld) * bpf2socks_udp_downlink_slot_size(false));
    free(u);
    state->uring = NULL;
}

int bpf2socks_uring_subscribe(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session) {
    struct bpf2socks_uring *u = state->uring;
    if (session->receiving || u->ring_error) return 0;
    if (u->withheld == u->slots) {
        u->starved = true;
        return 0;
    }
    size_t index = bpf2socks_udp_session_index(state, session);
    uint64_t tag = state->session_refs[index].relay.generation;
    if (bpf2socks_ring_recv(&u->ring, session->udp_fd, tag) < 0) return -1;
    session->receiving = true;
    return 0;
}

void bpf2socks_uring_cancel(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session) {
    struct bpf2socks_uring *u = state->uring;
    if (!session->receiving || u->ring_error) return;
    size_t index = bpf2socks_udp_session_index(state, session);
    /* The terminal CQE owns the transition to idle. Until then a quick
     * pause/resume must not install a second reader on this socket. */
    uint64_t tag = state->session_refs[index].relay.generation;
    if (bpf2socks_ring_cancel(&u->ring, tag) < 0) u->ring_error = errno;
}

/* A cancellation can fail while dispatch is borrowing ring buffers. Retire
 * the ring only between batches, before enabling any epoll readers. */
static int switch_to_epoll(struct bpf2socks_udp_state *state) {
    struct bpf2socks_uring *u = state->uring;
    if (!u->draining) {
        if (bpf2socks_ring_cancel_all(&u->ring) < 0) {
            if (errno == ETIME) return epoll_wait(state->epoll_fd, state->events, (int)state->event_cap, 0);
            return -1;
        }
        u->draining = true;
    }
    /* Preserve the worker's control-before-data ordering and bounded dispatch.
     * A datagram already in the CQ cannot be read again through epoll. */
    int pending = bpf2socks_ring_drain_pending(&u->ring);
    if (pending < 0) return -1;
    if (pending) return epoll_wait(state->epoll_fd, state->events, (int)state->event_cap, 0);

    bpf2socks_log("UDP worker %u switching to epoll after io_uring failure: errno=%d",
        state->worker_id, u->ring_error);
    bpf2socks_uring_close(state);
    for (size_t i = 0; i < state->sessions_initialized; ++i) {
        struct bpf2socks_udp_client_session *s = &state->sessions[i];
        if (!s->ring_relay) continue;
        s->ring_relay = false;
        s->receiving = false;
        if (bpf2socks_udp_epoll_add_events(state, s->udp_fd, &state->session_refs[i].relay,
                s->downlink_paused ? 0U : EPOLLIN) < 0) {
            bpf2socks_udp_session_drop(state, s);
        }
    }
    return 0;
}

static void refill(struct bpf2socks_udp_state *state) {
    struct bpf2socks_uring *u = state->uring;
    while (u->withheld && !bpf2socks_udp_budget_reserve(state->pending_budget,
            bpf2socks_udp_downlink_slot_size(false))) {
        bpf2socks_ring_provide(&u->ring, u->ids[--u->withheld]);
    }
}

/* ENOBUFS can mean that other CQEs still own every posted slot. Only
 * consult the kernel on this slow path. Idle sockets consume no buffer,
 * so recheck the head before leaving any remaining readers asleep. */
static void resume_readers(struct bpf2socks_udp_state *state) {
    struct bpf2socks_uring *u = state->uring;
    int available = 0;
    size_t index = u->resume_from;
    for (size_t n = 0; n < state->sessions_initialized; ++n) {
        struct bpf2socks_udp_client_session *s = &state->sessions[index];
        if (s->ring_relay && !s->downlink_paused && !s->receiving) {
            if (!available) {
                available = bpf2socks_ring_available(&u->ring);
                if (available <= 0) {
                    if (available < 0) u->ring_error = errno;
                    u->resume_from = index;
                    return;
                }
            }
            if (bpf2socks_uring_subscribe(state, s) < 0) bpf2socks_udp_session_drop(state, s);
            --available;
        }
        if (++index == state->sessions_initialized) index = 0;
    }
    u->starved = false;
}

int bpf2socks_uring_wait(struct bpf2socks_udp_state *state, int timeout) {
    struct bpf2socks_uring *u = state->uring;
    if (u->ring_error) return switch_to_epoll(state);
    refill(state);
    if (u->withheld == u->slots) {
        bpf2socks_udp_budget_wait(state->pending_budget, state->worker_id, false);
        refill(state);
        if (u->withheld == u->slots)
            return epoll_wait(state->epoll_fd, state->events, (int)state->event_cap, timeout);
    }
    if (u->starved) {
        resume_readers(state);
        if (u->ring_error) return switch_to_epoll(state);
    }
    if (bpf2socks_ring_wait(&u->ring, state->epoll_fd, timeout) < 0) return -1;
    /* Process any owner destruction and control events before handing out
     * payloads, including notifications arriving alongside an already full CQ. */
    return epoll_wait(state->epoll_fd, state->events, (int)state->event_cap, 0);
}

struct replies {
    uint64_t tag;
    unsigned int count;
    unsigned int ids[BPF2SOCKS_UDP_MAX_BATCH];
    struct bpf2socks_udp_rx_msg messages[BPF2SOCKS_UDP_MAX_BATCH];
};

static struct bpf2socks_udp_client_session *owner(struct bpf2socks_udp_state *state, uint64_t tag) {
    uint32_t index = (uint32_t)tag - 1;
    if (index >= state->sessions_initialized) return NULL;
    struct bpf2socks_udp_fd_ref *ref = &state->session_refs[index].relay;
    return ref->generation == tag ? ref->session : NULL;
}

static void flush(struct bpf2socks_udp_state *state, struct bpf2socks_bridge_worker *worker,
    struct replies *batch) {
    if (!batch->count) return;
    struct bpf2socks_uring *u = state->uring;
    struct bpf2socks_udp_client_session *s = owner(state, batch->tag);
    size_t slot = bpf2socks_udp_downlink_slot_size(false);
    state->downlink_read_reservation = batch->count * slot;
    if (s && bpf2socks_udp_forward_replies(state, worker, s, batch->messages, batch->count) < 0)
        bpf2socks_udp_session_drop(state, s);

    /* The queue took ownership of any bytes deducted from the reservation.
     * Reuse whole credits immediately, without a shared atomic per datagram. */
    for (unsigned int i = 0; i < batch->count; ++i) {
        if (state->downlink_read_reservation >= slot) {
            state->downlink_read_reservation -= slot;
            bpf2socks_ring_provide(&u->ring, batch->ids[i]);
        } else {
            u->ids[u->withheld++] = batch->ids[i];
        }
    }
    bpf2socks_udp_downlink_release_reservation(state);
    batch->count = 0;
}

int bpf2socks_uring_dispatch(struct bpf2socks_udp_state *state, struct bpf2socks_bridge_worker *worker) {
    struct bpf2socks_uring *u = state->uring;
    struct replies batch;
    batch.count = 0;
    struct io_uring_cqe c;
    /* Bound work per turn even if a busy peer immediately completes a rearm. */
    for (unsigned int i = 0; i < 2 * u->slots + 1 && bpf2socks_ring_pop(&u->ring, &c); ++i) {
        if (batch.count && batch.tag != c.user_data) flush(state, worker, &batch);
        if (!c.user_data) {
            /* A timed-out cancel-all may already have stopped the epoll poll. */
            if (u->ring_error && c.res == -ECANCELED) continue;
            if (c.res < 0) {
                errno = -c.res;
                return -1;
            }
            continue;
        }
        struct bpf2socks_udp_client_session *s = owner(state, c.user_data);
        bool terminal = !(c.flags & IORING_CQE_F_MORE);
        if (s && terminal) s->receiving = false;
        if (c.flags & IORING_CQE_F_BUFFER) {
            unsigned int id = c.flags >> IORING_CQE_BUFFER_SHIFT;
            if (id >= u->slots || c.res > (int)BPF2SOCKS_UDP_BUFFER_SIZE) {
                errno = EPROTO;
                return -1;
            }
            if (!s || c.res < 0) {
                bpf2socks_ring_provide(&u->ring, id);
            } else {
                batch.tag = c.user_data;
                batch.ids[batch.count] = id;
                bpf2socks_udp_decode(&batch.messages[batch.count++], bpf2socks_ring_buffer(&u->ring, id),
                    (size_t)c.res, worker->config->flow_metadata_token);
            }
        }
        if (terminal || batch.count == state->batch_size) flush(state, worker, &batch);
        if (!terminal || !(s = owner(state, c.user_data))) continue;
        if (c.res == -ENOBUFS) {
            u->starved = true;
        } else if (c.res < 0 && c.res != -ECANCELED && c.res != -EAGAIN) {
            bpf2socks_udp_session_drop(state, s);
        } else if (!s->downlink_paused && bpf2socks_uring_subscribe(state, s) < 0) {
            bpf2socks_udp_session_drop(state, s);
        }
    }
    flush(state, worker, &batch);
    return 0;
}
