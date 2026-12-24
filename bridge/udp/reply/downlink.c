// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "bridge/udp/reply/downlink.h"
#include "bridge/internal.h"
#include "bridge/udp/budget.h"
#include "bridge/udp/events.h"
#include "bridge/udp/packet.h"
#include "bridge/udp/reply/binding.h"
#include "bridge/udp/reply/queue.h"
#include "bridge/udp/reply/socket.h"
#include "bridge/udp/session.h"
#include "bridge/udp/state.h"
#include "core/util.h"
#include "fastpath/udp.h"
#include "fastpath/uring/uring.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

struct bpf2socks_udp_downlink_packet {
    struct bpf2socks_udp_downlink_queue_node queue_node;
    struct bpf2socks_udp_reply_binding *binding;
    size_t payload_len;
    size_t allocation_bytes;
    uint8_t payload[];
};

static struct bpf2socks_udp_downlink_packet *alloc_downlink_packet(
    struct bpf2socks_udp_state *state,
    size_t payload_len) {
    if (state == NULL || state->pending_budget == NULL ||
        payload_len > SIZE_MAX - sizeof(struct bpf2socks_udp_downlink_packet)) {
        errno = ENOBUFS;
        return NULL;
    }
    size_t allocation_bytes = sizeof(struct bpf2socks_udp_downlink_packet) + payload_len;
    bool uses_read_reservation = state->downlink_read_reservation >= allocation_bytes;
    if (uses_read_reservation) {
        state->downlink_read_reservation -= allocation_bytes;
    } else if (bpf2socks_udp_budget_reserve(state->pending_budget, allocation_bytes) < 0) {
        return NULL;
    }
    struct bpf2socks_udp_downlink_packet *packet = malloc(allocation_bytes);
    if (packet == NULL) {
        if (uses_read_reservation) {
            state->downlink_read_reservation += allocation_bytes;
        } else {
            (void)bpf2socks_udp_budget_release(state->pending_budget, allocation_bytes);
        }
        errno = ENOMEM;
        return NULL;
    }
    memset(packet, 0, sizeof(*packet));
    packet->allocation_bytes = allocation_bytes;
    return packet;
}

size_t bpf2socks_udp_downlink_slot_size(bool gro) {
    /* The aggregate shares one payload limit but each segment may need a queue node. */
    size_t packets = gro ? BPF2SOCKS_GRO_SEGMENTS : 1;
    return BPF2SOCKS_UDP_BUFFER_SIZE + packets * sizeof(struct bpf2socks_udp_downlink_packet);
}

void bpf2socks_udp_downlink_release_reservation(struct bpf2socks_udp_state *state) {
    if (state == NULL || state->downlink_read_reservation == 0U) return;
    size_t bytes = state->downlink_read_reservation;
    state->downlink_read_reservation = 0U;
    if (state->pending_budget != NULL) {
        (void)bpf2socks_udp_budget_release(state->pending_budget, bytes);
    }
}

int bpf2socks_udp_downlink_reserve_slots(struct bpf2socks_udp_state *state, uint32_t *batch, size_t slot_bytes) {
    if (state == NULL || state->pending_budget == NULL || batch == NULL || *batch == 0U ||
        state->downlink_read_reservation != 0U) {
        errno = EINVAL;
        return -1;
    }
    uint32_t candidate = *batch;
    for (;;) {
        if ((size_t)candidate <= SIZE_MAX / slot_bytes) {
            size_t bytes = (size_t)candidate * slot_bytes;
            if (bpf2socks_udp_budget_reserve(state->pending_budget, bytes) == 0) {
                state->downlink_read_reservation = bytes;
                *batch = candidate;
                return 0;
            }
        } else {
            errno = EOVERFLOW;
        }
        if (candidate == 1U) return -1;
        candidate = (candidate + 1U) / 2U;
    }
}

static void release_downlink_packet(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    struct bpf2socks_udp_downlink_packet *packet) {
    if (state == NULL || packet == NULL) return;
    if (session != NULL && session->downlink_pending_count > 0U) {
        --session->downlink_pending_count;
    }
    if (packet->binding != NULL && packet->binding->downlink_pending_count > 0U) {
        --packet->binding->downlink_pending_count;
    }
    size_t allocation_bytes = packet->allocation_bytes;
    free(packet);
    if (state->pending_budget != NULL) {
        (void)bpf2socks_udp_budget_release(state->pending_budget, allocation_bytes);
    }
}

struct bpf2socks_udp_downlink_channel *bpf2socks_udp_downlink_find_channel(
    const struct bpf2socks_udp_client_session *session,
    const struct bpf2socks_udp_reply_binding *binding,
    int source_fd,
    bool use_pktinfo,
    bool raw) {
    if (session == NULL) return NULL;
    bool binding_source = binding != NULL && binding->reply_fd == source_fd && source_fd >= 0;
    for (struct bpf2socks_udp_downlink_channel *channel = session->downlink_channels;
        channel != NULL;
        channel = channel->next) {
        if (channel->source_binding == (binding_source ? binding : NULL) &&
            (!binding_source || channel->source_binding_generation == binding->reply_fd_generation) &&
            channel->source_fd == source_fd &&
            channel->use_pktinfo == use_pktinfo &&
            channel->raw == raw) {
            return channel;
        }
    }
    return NULL;
}

int bpf2socks_udp_downlink_set_paused(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    bool paused) {
    if (state == NULL || session == NULL || !session->used ||
        session->stage != BPF2SOCKS_UDP_SESSION_READY || session->udp_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    if (session->downlink_paused == paused) return 0;
    size_t index = bpf2socks_udp_session_index(state, session);
    if (index >= state->session_cap) {
        errno = EINVAL;
        return -1;
    }
    if (session->ring_relay) {
        if (paused) bpf2socks_uring_cancel(state, session);
        else if (bpf2socks_uring_subscribe(state, session) < 0) return -1;
    } else if (bpf2socks_udp_epoll_modify(
            state,
            session->udp_fd,
            &state->session_refs[index].relay,
            paused ? 0U : EPOLLIN) < 0) {
        return -1;
    }
    session->downlink_paused = paused;
    if (!paused && session->release_retry_ms == BPF2SOCKS_NO_DEADLINE) {
        session->release_retry_ms = bpf2socks_now_ms();
        bpf2socks_deadline_note(&state->release_retry_due_ms, session->release_retry_ms);
    }
    return 0;
}

void bpf2socks_udp_downlink_set_waiting(struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session, bool waiting) {
    if (session->downlink_waiting_budget == waiting) return;
    session->downlink_waiting_budget = waiting;
    size_t *count = session->gro ? &state->gro_waiters : &state->plain_waiters;
    if (waiting) ++*count;
    else --*count;
}

static bool slot_available(struct bpf2socks_udp_state *state, bool gro) {
    struct bpf2socks_udp_budget *budget = state->pending_budget;
    size_t required = bpf2socks_udp_downlink_slot_size(gro);
    if (budget->cap_bytes - bpf2socks_udp_budget_used(budget) >= required) return true;
    /* Register before rechecking so a concurrent release cannot be missed. */
    bpf2socks_udp_budget_wait(budget, state->worker_id, gro);
    return budget->cap_bytes - bpf2socks_udp_budget_used(budget) >= required;
}

void bpf2socks_udp_downlink_resume_budget_waiters(struct bpf2socks_udp_state *state) {
    bool plain = state->plain_waiters && slot_available(state, false);
    bool gro = state->gro_waiters && slot_available(state, true);
    if (!plain && !gro) return;
    for (size_t i = 0; i < state->sessions_initialized; ++i) {
        struct bpf2socks_udp_client_session *session = &state->sessions[i];
        if (!session->downlink_waiting_budget || session->downlink_pending_count ||
            !(session->gro ? gro : plain)) continue;
        if (bpf2socks_udp_downlink_set_paused(state, session, false) == 0) {
            bpf2socks_udp_downlink_set_waiting(state, session, false);
        } else {
            bpf2socks_udp_session_drop(state, session);
        }
    }
}

static void unlink_downlink_channel(
    struct bpf2socks_udp_client_session *session,
    struct bpf2socks_udp_downlink_channel *channel) {
    if (session == NULL || channel == NULL) return;
    struct bpf2socks_udp_downlink_channel **slot = &session->downlink_channels;
    while (*slot != NULL) {
        if (*slot == channel) {
            *slot = channel->next;
            channel->next = NULL;
            return;
        }
        slot = &(*slot)->next;
    }
}

/*
 * A writable UDP socket may still return ENOBUFS. Keep the one-shot watch
 * disabled until a retry is due instead of waking on the same EPOLLOUT.
 */
static void defer_downlink(struct bpf2socks_udp_state *state, struct bpf2socks_udp_downlink_channel *channel) {
    if (channel->retry_delay_ms < 128U) {
        channel->retry_delay_ms = channel->retry_delay_ms ? channel->retry_delay_ms * 2U : 1U;
    }
    channel->retry_ms = bpf2socks_now_ms() + channel->retry_delay_ms;
    struct bpf2socks_udp_downlink_channel **slot = &state->downlink_retries;
    while (*slot && (*slot)->retry_ms < channel->retry_ms) slot = &(*slot)->retry_next;
    channel->retry_next = *slot;
    *slot = channel;
}

/* All queues have the same stall timeout. Keep them ordered by the last
 * successful send, independently of EPOLLOUT, retries and uplink traffic. */
static void untrack_progress(struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_downlink_channel *channel) {
    if (channel->older) channel->older->newer = channel->newer;
    else state->downlink_oldest = channel->newer;
    if (channel->newer) channel->newer->older = channel->older;
    else state->downlink_newest = channel->older;
}

static void note_progress(struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_downlink_channel *channel, uint64_t now_ms) {
    if (channel->expires_ms) untrack_progress(state, channel);
    channel->expires_ms = now_ms + state->idle_timeout_ms;
    channel->older = state->downlink_newest;
    channel->newer = NULL;
    if (channel->older) channel->older->newer = channel;
    else state->downlink_oldest = channel;
    state->downlink_newest = channel;
}

static void retire_downlink_channel(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    struct bpf2socks_udp_downlink_channel *channel,
    bool resume_session) {
    if (state == NULL || channel == NULL) return;
    if (channel->retry_ms) {
        struct bpf2socks_udp_downlink_channel **slot = &state->downlink_retries;
        while (*slot && *slot != channel) slot = &(*slot)->retry_next;
        if (*slot) *slot = channel->retry_next;
    }
    if (channel->expires_ms) untrack_progress(state, channel);
    unlink_downlink_channel(session, channel);
    bpf2socks_udp_epoll_remove(state, channel->fd);
    if (channel->fd >= 0) close(channel->fd);
    channel->fd = -1;
    while (channel->queue.head != NULL) {
        struct bpf2socks_udp_downlink_packet *packet = (struct bpf2socks_udp_downlink_packet *)
            bpf2socks_udp_downlink_queue_pop(&channel->queue);
        release_downlink_packet(state, session, packet);
    }
    channel->ref.session = NULL;
    channel->next = state->retired_downlink_channels;
    state->retired_downlink_channels = channel;
    if (resume_session && session != NULL && session->used &&
        session->downlink_pending_count == 0U && !session->downlink_waiting_budget &&
        session->downlink_paused) {
        if (bpf2socks_udp_downlink_set_paused(state, session, false) < 0) {
            bpf2socks_udp_session_drop(state, session);
        }
    }
}

void bpf2socks_udp_downlink_maintain(struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker, uint64_t now_ms) {
    while (state->downlink_oldest && state->downlink_oldest->expires_ms <= now_ms) {
        struct bpf2socks_udp_downlink_channel *channel = state->downlink_oldest;
        for (struct bpf2socks_udp_downlink_queue_node *p = channel->queue.head; p; p = p->next)
            ++worker->udp_stats.udp_drops_send_busy;
        retire_downlink_channel(state, channel->ref.session, channel, true);
    }
    while (state->downlink_retries && state->downlink_retries->retry_ms <= now_ms) {
        struct bpf2socks_udp_downlink_channel *channel = state->downlink_retries;
        state->downlink_retries = channel->retry_next;
        channel->retry_ms = 0U;
        if (bpf2socks_udp_epoll_modify(state, channel->fd, &channel->ref, EPOLLOUT | EPOLLONESHOT) < 0) {
            bpf2socks_udp_session_drop(state, channel->ref.session);
        }
    }
}

void bpf2socks_udp_downlink_free_retired(struct bpf2socks_udp_state *state) {
    if (state == NULL) return;
    struct bpf2socks_udp_downlink_channel *channel = state->retired_downlink_channels;
    while (channel != NULL) {
        struct bpf2socks_udp_downlink_channel *next = channel->next;
        free(channel);
        channel = next;
    }
    state->retired_downlink_channels = NULL;
}

void bpf2socks_udp_downlink_release_session(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session) {
    if (state == NULL || session == NULL) return;
    while (session->downlink_channels != NULL) {
        retire_downlink_channel(state, session, session->downlink_channels, false);
    }
    session->downlink_pending_count = 0U;
    session->downlink_paused = false;
    bpf2socks_udp_downlink_set_waiting(state, session, false);
}

static struct bpf2socks_udp_downlink_channel *create_downlink_channel(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    struct bpf2socks_udp_reply_binding *binding,
    int source_fd,
    bool use_pktinfo,
    bool raw) {
    if (state == NULL || session == NULL || source_fd < 0) {
        errno = EINVAL;
        return NULL;
    }
    int fd = dup(source_fd);
    if (fd < 0) return NULL;
    struct bpf2socks_udp_downlink_channel *channel = calloc(1U, sizeof(*channel));
    if (channel == NULL) {
        int saved = errno;
        close(fd);
        errno = saved;
        return NULL;
    }
    channel->fd = fd;
    channel->source_fd = source_fd;
    if (binding != NULL && binding->reply_fd == source_fd) {
        channel->source_binding = binding;
        channel->source_binding_generation = binding->reply_fd_generation;
    }
    channel->use_pktinfo = use_pktinfo;
    channel->raw = raw;
    bpf2socks_udp_downlink_queue_init(&channel->queue);
    channel->ref.kind = BPF2SOCKS_UDP_FD_DOWNLINK;
    channel->ref.fd = fd;
    channel->ref.session = session;
    channel->ref.downlink = channel;
    if (bpf2socks_udp_epoll_add_events(state, fd, &channel->ref, EPOLLOUT | EPOLLONESHOT) < 0) {
        int saved = errno;
        close(fd);
        free(channel);
        errno = saved;
        return NULL;
    }
    channel->next = session->downlink_channels;
    session->downlink_channels = channel;
    return channel;
}

int bpf2socks_udp_downlink_queue_packet(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    struct bpf2socks_udp_reply_binding *binding,
    const struct bpf2socks_udp_rx_msg *message,
    int source_fd,
    bool use_pktinfo,
    bool raw) {
    if (state == NULL || session == NULL || binding == NULL || message == NULL || source_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    struct bpf2socks_udp_downlink_channel *channel =
        bpf2socks_udp_downlink_find_channel(session, binding, source_fd, use_pktinfo, raw);
    bool created = false;
    if (channel == NULL) {
        channel = create_downlink_channel(state, session, binding, source_fd, use_pktinfo, raw);
        if (channel == NULL) return -1;
        created = true;
    }
    struct bpf2socks_udp_downlink_packet *packet = alloc_downlink_packet(state, message->payload_len);
    if (packet == NULL) {
        if (created) retire_downlink_channel(state, session, channel, false);
        return -1;
    }
    packet->binding = binding;
    packet->payload_len = message->payload_len;
    memcpy(packet->payload, message->payload, message->payload_len);
    bpf2socks_udp_downlink_queue_push(&channel->queue, &packet->queue_node);
    ++session->downlink_pending_count;
    ++binding->downlink_pending_count;
    bpf2socks_udp_downlink_set_waiting(state, session, false);
    uint64_t now_ms = bpf2socks_now_ms();
    if (created) note_progress(state, channel, now_ms);
    session->last_seen_ms = now_ms;
    binding->last_seen_ms = now_ms;
    bpf2socks_udp_lru_touch(state, session);
    bpf2socks_udp_binding_lru_touch(state, binding);
    return bpf2socks_udp_downlink_set_paused(state, session, true);
}

void bpf2socks_udp_downlink_batch_init(struct bpf2socks_udp_downlink_batch *batch) {
    /* The first enqueue sets the destination and fills each used slot. */
    batch->count = 0U;
}

/* Each send carries exactly one pktinfo control message. */
#define PKTINFO_SPACE (sizeof(struct in_pktinfo) > sizeof(struct in6_pktinfo) \
    ? CMSG_SPACE(sizeof(struct in_pktinfo)) : CMSG_SPACE(sizeof(struct in6_pktinfo)))

static int fill_udp_downlink_pktinfo(
    struct msghdr *msg,
    char *control,
    size_t control_size,
    const struct bpf2socks_udp_client_session *session,
    const struct bpf2socks_udp_reply_binding *binding) {
    msg->msg_control = control;
    msg->msg_controllen = control_size;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(msg);
    if (cmsg == NULL) {
        errno = EMSGSIZE;
        return -1;
    }

    if (session->client_addr.ss_family == AF_INET6) {
        cmsg->cmsg_level = IPPROTO_IPV6;
        cmsg->cmsg_type = IPV6_PKTINFO;
        cmsg->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo));
        struct in6_pktinfo *pktinfo = (struct in6_pktinfo *)CMSG_DATA(cmsg);
        memset(pktinfo, 0, sizeof(*pktinfo));
        memcpy(&pktinfo->ipi6_addr, binding->token_addr, 16);
        msg->msg_controllen = CMSG_SPACE(sizeof(struct in6_pktinfo));
    } else {
        cmsg->cmsg_level = IPPROTO_IP;
        cmsg->cmsg_type = IP_PKTINFO;
        cmsg->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo));
        struct in_pktinfo *pktinfo = (struct in_pktinfo *)CMSG_DATA(cmsg);
        memset(pktinfo, 0, sizeof(*pktinfo));
        memcpy(&pktinfo->ipi_spec_dst, binding->token_addr, 4);
        msg->msg_controllen = CMSG_SPACE(sizeof(struct in_pktinfo));
    }
    return 0;
}

static enum bpf2socks_udp_downlink_send_result send_downlink_channel_packet(
    struct bpf2socks_udp_downlink_channel *channel,
    const struct bpf2socks_udp_client_session *session,
    const struct bpf2socks_udp_downlink_packet *packet) {
    if (channel == NULL || session == NULL || packet == NULL || packet->binding == NULL) {
        errno = EINVAL;
        return BPF2SOCKS_UDP_DOWNLINK_SEND_FATAL;
    }
    if (channel->raw) {
        int sent = packet->binding->original_dst.family == AF_INET6
            ? bpf2socks_udp_raw_send6(
                  channel->fd,
                  session,
                  packet->binding,
                  packet->payload,
                  packet->payload_len)
            : bpf2socks_udp_raw_send4(
                  channel->fd,
                  session,
                  packet->binding,
                  packet->payload,
                  packet->payload_len);
        int send_errno = errno;
        return sent == 0
            ? BPF2SOCKS_UDP_DOWNLINK_SEND_COMPLETE
            : bpf2socks_udp_downlink_classify_send_result(-1, 1U, send_errno);
    }

    struct mmsghdr vec;
    struct iovec iov;
    _Alignas(struct cmsghdr) char control[PKTINFO_SPACE];
    memset(&vec, 0, sizeof(vec));
    memset(control, 0, sizeof(control));
    iov.iov_base = (void *)packet->payload;
    iov.iov_len = packet->payload_len;
    vec.msg_hdr.msg_name = (void *)&session->client_addr;
    vec.msg_hdr.msg_namelen = session->client_addr_len;
    vec.msg_hdr.msg_iov = &iov;
    vec.msg_hdr.msg_iovlen = 1U;
    if (channel->use_pktinfo &&
        fill_udp_downlink_pktinfo(
            &vec.msg_hdr,
            control,
            sizeof(control),
            session,
            packet->binding) < 0) {
        return BPF2SOCKS_UDP_DOWNLINK_SEND_FATAL;
    }
    int sent = sendmmsg(channel->fd, &vec, 1U, 0);
    int send_errno = errno;
    return bpf2socks_udp_downlink_classify_send_result(sent, 1U, send_errno);
}

int bpf2socks_udp_downlink_flush_channel(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_downlink_channel *channel) {
    if (state == NULL || worker == NULL || channel == NULL || channel->ref.session == NULL) {
        errno = EINVAL;
        return -1;
    }
    struct bpf2socks_udp_client_session *session = channel->ref.session;
    while (channel->queue.head != NULL) {
        struct bpf2socks_udp_downlink_packet *packet = (struct bpf2socks_udp_downlink_packet *)channel->queue.head;
        enum bpf2socks_udp_downlink_send_result result =
            send_downlink_channel_packet(channel, session, packet);
        if (result == BPF2SOCKS_UDP_DOWNLINK_SEND_RETRY) {
            defer_downlink(state, channel);
            return 0;
        }
        if (result == BPF2SOCKS_UDP_DOWNLINK_SEND_FATAL) return -1;
        channel->retry_delay_ms = 0U;

        if (result == BPF2SOCKS_UDP_DOWNLINK_SEND_OVERSIZED) {
            ++worker->udp_stats.udp_drops_oversized;
        } else {
            uint64_t now_ms = bpf2socks_now_ms();
            session->last_seen_ms = now_ms;
            packet->binding->last_seen_ms = now_ms;
            if (packet->queue_node.next) note_progress(state, channel, now_ms);
            bpf2socks_udp_lru_touch(state, session);
            bpf2socks_udp_binding_lru_touch(state, packet->binding);
            ++worker->udp_stats.udp_packets_to_client;
            ++worker->udp_stats.udp_copy_sends;
        }
        (void)bpf2socks_udp_downlink_queue_pop(&channel->queue);
        release_downlink_packet(state, session, packet);
    }
    retire_downlink_channel(state, session, channel, true);
    return 0;
}

int bpf2socks_udp_downlink_batch_flush(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_downlink_batch *batch,
    struct bpf2socks_bridge_worker *worker) {
    if (batch->count == 0U) return 0;

    struct mmsghdr vec[BPF2SOCKS_UDP_MAX_BATCH];
    struct iovec iov[BPF2SOCKS_UDP_MAX_BATCH];
    _Alignas(struct cmsghdr) char control[BPF2SOCKS_UDP_MAX_BATCH][PKTINFO_SPACE];
    memset(vec, 0, batch->count * sizeof(vec[0]));
    if (batch->use_pktinfo) memset(control, 0, batch->count * sizeof(control[0]));

    bpf2socks_send_fn send_batch = state && batch->use_pktinfo ? batch->session->send_client : bpf2socks_plain_send;
    for (unsigned int i = 0U; i < batch->count; ++i) {
        if (batch->bindings[i] != batch->bindings[0]) send_batch = bpf2socks_plain_send;
        const struct bpf2socks_udp_rx_msg *message = batch->messages[i];
        iov[i].iov_base = message->payload;
        iov[i].iov_len = message->payload_len;
        vec[i].msg_hdr.msg_name = &batch->session->client_addr;
        vec[i].msg_hdr.msg_namelen = batch->session->client_addr_len;
        vec[i].msg_hdr.msg_iov = &iov[i];
        vec[i].msg_hdr.msg_iovlen = 1U;
        if (batch->use_pktinfo &&
            fill_udp_downlink_pktinfo(
                &vec[i].msg_hdr,
                control[i],
                sizeof(control[i]),
                batch->session,
                batch->bindings[i]) < 0) {
            return -1;
        }
    }

    /* An error identifies the first unsent datagram. A positive partial
     * result only tells us which prefix was accepted, so queue its suffix. */
    unsigned int offset = 0;
    while (offset < batch->count) {
        unsigned int count = batch->count - offset;
        int sent = send_batch(batch->fd, vec + offset, count, 0);
        enum bpf2socks_udp_downlink_send_result result =
            bpf2socks_udp_downlink_classify_send_result(sent, count, errno);
        if (result == BPF2SOCKS_UDP_DOWNLINK_SEND_FATAL) return -1;
        if (result == BPF2SOCKS_UDP_DOWNLINK_SEND_OVERSIZED) {
            ++worker->udp_stats.udp_drops_oversized;
            ++offset;
            continue;
        }

        uint64_t now_ms = bpf2socks_now_ms();
        batch->session->last_seen_ms = now_ms;
        if (state != NULL) bpf2socks_udp_lru_touch(state, batch->session);
        for (int i = 0; i < sent; ++i) {
            struct bpf2socks_udp_reply_binding *binding = batch->bindings[offset++];
            binding->last_seen_ms = now_ms;
            if (state) bpf2socks_udp_binding_lru_touch(state, binding);
            ++worker->udp_stats.udp_packets_to_client;
            ++worker->udp_stats.udp_copy_sends;
        }
        if (result == BPF2SOCKS_UDP_DOWNLINK_SEND_RETRY) {
            if (state == NULL || batch->session->udp_fd < 0) return -1;
            for (; offset < batch->count; ++offset) {
                if (bpf2socks_udp_downlink_queue_packet(state, batch->session, batch->bindings[offset],
                        batch->messages[offset], batch->fd, batch->use_pktinfo, false) < 0) return -1;
            }
        }
    }

    bpf2socks_udp_downlink_batch_init(batch);
    return 0;
}

static bool udp_downlink_batch_matches(
    const struct bpf2socks_udp_downlink_batch *batch,
    int fd,
    bool use_pktinfo,
    const struct bpf2socks_udp_client_session *session) {
    return batch->count > 0U &&
        batch->fd == fd &&
        batch->use_pktinfo == use_pktinfo &&
        batch->session == session;
}

int bpf2socks_udp_downlink_batch_queue(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_downlink_batch *batch,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_client_session *session,
    struct bpf2socks_udp_reply_binding *binding,
    const struct bpf2socks_udp_rx_msg *message,
    int fd,
    bool use_pktinfo) {
    if (bpf2socks_udp_downlink_find_channel(session, binding, fd, use_pktinfo, false) != NULL) {
        if (batch->count > 0U && bpf2socks_udp_downlink_batch_flush(state, batch, worker) < 0) return -1;
        return bpf2socks_udp_downlink_queue_packet(state, session, binding, message, fd, use_pktinfo, false);
    }
    if (batch->count > 0U && !udp_downlink_batch_matches(batch, fd, use_pktinfo, session)) {
        if (bpf2socks_udp_downlink_batch_flush(state, batch, worker) < 0) return -1;
    }
    if (batch->count == 0U) {
        batch->fd = fd;
        batch->use_pktinfo = use_pktinfo;
        batch->session = session;
    }
    batch->bindings[batch->count] = binding;
    batch->messages[batch->count] = message;
    ++batch->count;
    if (batch->count >= BPF2SOCKS_UDP_MAX_BATCH) {
        return bpf2socks_udp_downlink_batch_flush(state, batch, worker);
    }
    return 0;
}
