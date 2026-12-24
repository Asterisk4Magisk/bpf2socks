// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "bridge/udp/session.h"
#include "bridge/internal.h"
#include "bridge/udp/associate.h"
#include "bridge/udp/budget.h"
#include "bridge/udp/events.h"
#include "bridge/udp/packet.h"
#include "bridge/udp/relay_registry.h"
#include "bridge/udp/release.h"
#include "bridge/udp/reply/binding.h"
#include "bridge/udp/reply/downlink.h"
#include "bridge/udp/state.h"
#include "core/socket_util.h"
#include "core/util.h"
#include "fastpath/uring/uring.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

static bool same_sockaddr(
    const struct sockaddr_storage *a,
    socklen_t a_len,
    const struct sockaddr_storage *b,
    socklen_t b_len) {
    if (a->ss_family != b->ss_family || a_len != b_len) return false;
    if (a->ss_family == AF_INET) {
        const struct sockaddr_in *ia = (const struct sockaddr_in *)a;
        const struct sockaddr_in *ib = (const struct sockaddr_in *)b;
        return ia->sin_port == ib->sin_port && ia->sin_addr.s_addr == ib->sin_addr.s_addr;
    }
    return memcmp(a, b, a_len) == 0;
}

static uint32_t sockaddr_hash(const struct sockaddr_storage *addr, socklen_t addr_len) {
    if (addr->ss_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)addr;
        struct {
            uint16_t family;
            uint16_t port;
            uint32_t address;
        } key;
        key.family = AF_INET;
        key.port = in->sin_port;
        key.address = in->sin_addr.s_addr;
        return bpf2socks_hash_bytes(&key, sizeof(key));
    }
    return bpf2socks_hash_bytes(addr, addr_len);
}

static void lru_remove(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session) {
    if (session->lru_prev != NULL) session->lru_prev->lru_next = session->lru_next;
    if (session->lru_next != NULL) session->lru_next->lru_prev = session->lru_prev;
    if (state->lru_head == session) state->lru_head = session->lru_next;
    if (state->lru_tail == session) state->lru_tail = session->lru_prev;
    session->lru_prev = NULL;
    session->lru_next = NULL;
}

static void lru_add_tail(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session) {
    session->lru_prev = state->lru_tail;
    session->lru_next = NULL;
    if (state->lru_tail != NULL) state->lru_tail->lru_next = session;
    state->lru_tail = session;
    if (state->lru_head == NULL) state->lru_head = session;
}

void bpf2socks_udp_lru_touch(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session) {
    if (state->lru_tail == session) return;
    lru_remove(state, session);
    lru_add_tail(state, session);
}

/* Sessions enter the handshake list in creation order, so its head expires first. */
void bpf2socks_udp_handshake_add_tail(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    uint64_t now_ms) {
    session->handshake_started_ms = now_ms;
    session->handshake_prev = state->handshake_tail;
    session->handshake_next = NULL;
    if (state->handshake_tail != NULL) state->handshake_tail->handshake_next = session;
    state->handshake_tail = session;
    if (state->handshake_head == NULL) state->handshake_head = session;
    session->handshake_linked = true;
}

void bpf2socks_udp_handshake_remove(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session) {
    if (!session->handshake_linked) return;
    if (session->handshake_prev != NULL) session->handshake_prev->handshake_next = session->handshake_next;
    if (session->handshake_next != NULL) session->handshake_next->handshake_prev = session->handshake_prev;
    if (state->handshake_head == session) state->handshake_head = session->handshake_next;
    if (state->handshake_tail == session) state->handshake_tail = session->handshake_prev;
    session->handshake_prev = NULL;
    session->handshake_next = NULL;
    session->handshake_linked = false;
}

size_t bpf2socks_udp_session_index(const struct bpf2socks_udp_state *state, const struct bpf2socks_udp_client_session *session) {
    return (size_t)(session - state->sessions);
}

static struct bpf2socks_udp_pending_packet *alloc_pending_packet(
    struct bpf2socks_udp_state *state,
    size_t payload_len) {
    if (state == NULL || state->pending_budget == NULL ||
        payload_len > SIZE_MAX - sizeof(struct bpf2socks_udp_pending_packet)) {
        errno = ENOBUFS;
        return NULL;
    }
    size_t allocation_bytes = sizeof(struct bpf2socks_udp_pending_packet) + payload_len;
    if (bpf2socks_udp_budget_reserve(state->pending_budget, allocation_bytes) < 0) return NULL;
    struct bpf2socks_udp_pending_packet *packet = malloc(allocation_bytes);
    if (packet == NULL) {
        (void)bpf2socks_udp_budget_release(state->pending_budget, allocation_bytes);
        errno = ENOMEM;
        return NULL;
    }
    memset(packet, 0, sizeof(*packet));
    packet->payload = (uint8_t *)(packet + 1);
    packet->allocation_bytes = allocation_bytes;
    return packet;
}

void bpf2socks_udp_session_release_pending(struct bpf2socks_udp_state *state, struct bpf2socks_udp_pending_packet *packet) {
    if (state == NULL || packet == NULL) return;
    size_t allocation_bytes = packet->allocation_bytes;
    free(packet);
    if (state->pending_budget != NULL) {
        (void)bpf2socks_udp_budget_release(state->pending_budget, allocation_bytes);
    }
}

static void release_session_pending_packets(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session) {
    if (state == NULL || session == NULL) return;
    struct bpf2socks_udp_pending_packet *packet = session->pending_head;
    while (packet != NULL) {
        struct bpf2socks_udp_pending_packet *next = packet->next;
        bpf2socks_udp_session_release_pending(state, packet);
        packet = next;
    }
    session->pending_head = NULL;
    session->pending_tail = NULL;
}

int bpf2socks_udp_session_queue_pending(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    const struct bpf2socks_sockaddr *original_dst,
    const uint8_t *payload,
    size_t payload_len,
    size_t payload_cap) {
    if (state == NULL || session == NULL || original_dst == NULL || payload == NULL || payload_len > payload_cap) {
        errno = EINVAL;
        return -1;
    }
    struct bpf2socks_udp_pending_packet *packet = alloc_pending_packet(state, payload_len);
    if (packet == NULL) return -1;
    packet->original_dst = *original_dst;
    packet->payload_len = payload_len;
    memcpy(packet->payload, payload, payload_len);
    packet->next = NULL;
    if (session->pending_tail != NULL) {
        session->pending_tail->next = packet;
    } else {
        session->pending_head = packet;
    }
    session->pending_tail = packet;
    session->last_seen_ms = bpf2socks_now_ms();
    bpf2socks_udp_lru_touch(state, session);
    return 0;
}

void bpf2socks_udp_session_close(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session) {
    if (session == NULL || !session->used) return;
    if (session->relay_port_claimed) {
        bpf2socks_udp_relay_port_release(state->relay_registry, session->relay_port);
    }
    release_session_pending_packets(state, session);
    bpf2socks_udp_downlink_release_session(state, session);
    if (session->tcp_fd >= 0) close(session->tcp_fd);
    if (session->udp_fd >= 0) close(session->udp_fd);
    while (session->bindings != NULL) {
        bpf2socks_udp_binding_destroy(state, session->bindings);
    }
    memset(session, 0, sizeof(*session));
    session->tcp_fd = -1;
    session->udp_fd = -1;
}

static uint32_t session_bucket(const struct sockaddr_storage *addr, socklen_t addr_len) {
    return sockaddr_hash(addr, addr_len) % BPF2SOCKS_SESSION_HASH_BUCKETS;
}

struct bpf2socks_udp_client_session *bpf2socks_udp_session_find(
    struct bpf2socks_udp_state *state,
    const struct bpf2socks_udp_client_packet *packet,
    const struct bpf2socks_udp_client_session *previous) {
    struct bpf2socks_udp_client_session *session = previous != NULL
        ? previous->next
        : state->session_buckets[session_bucket(&packet->client_addr, packet->client_addr_len)];
    for (; session != NULL; session = session->next) {
        if (session->used &&
            same_sockaddr(&session->client_addr, session->client_addr_len, &packet->client_addr, packet->client_addr_len)) {
            return session;
        }
    }
    return NULL;
}

static void unlink_session_from_hash(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session) {
    uint32_t bucket = session_bucket(&session->client_addr, session->client_addr_len);
    struct bpf2socks_udp_client_session **slot = &state->session_buckets[bucket];
    while (*slot != NULL) {
        if (*slot == session) {
            *slot = session->next;
            session->next = NULL;
            return;
        }
        slot = &(*slot)->next;
    }
}

void bpf2socks_udp_session_drop(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session) {
    if (state == NULL || session == NULL || !session->used) return;
    bpf2socks_udp_epoll_remove(state, session->tcp_fd);
    if (session->ring_relay) {
        bpf2socks_uring_cancel(state, session);
    } else {
        bpf2socks_udp_epoll_remove(state, session->udp_fd);
    }
    size_t index = bpf2socks_udp_session_index(state, session);
    if (index < state->session_cap) {
        memset(&state->session_refs[index], 0, sizeof(state->session_refs[index]));
    }
    unlink_session_from_hash(state, session);
    lru_remove(state, session);
    bpf2socks_udp_handshake_remove(state, session);
    if (bpf2socks_sockaddr_is_loopback(&session->client_addr) && state->local_session_count > 0U) {
        --state->local_session_count;
    }
    bpf2socks_udp_session_close(state, session);
    session->free_next = state->free_sessions;
    state->free_sessions = session;
}

void bpf2socks_udp_session_control_event(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    uint32_t events) {
    if (session == NULL || session->tcp_fd < 0) return;
    if (bpf2socks_udp_control_event_is_failure(session->tcp_fd, events)) {
        bpf2socks_udp_session_drop(state, session);
    }
}

static struct bpf2socks_udp_client_session *alloc_session(struct bpf2socks_udp_state *state, struct bpf2socks_bridge_worker *worker) {
    if (state->free_sessions != NULL) {
        struct bpf2socks_udp_client_session *session = state->free_sessions;
        state->free_sessions = session->free_next;
        session->free_next = NULL;
        return session;
    }
    if (state->sessions_initialized < state->session_cap) {
        return &state->sessions[state->sessions_initialized++];
    }
    /*
     * Sessions that already exchanged datagrams move to the LRU tail, so the
     * least recently seen ones are often still in the SOCKS5 handshake with
     * their first datagram queued. Evict an established session first and a
     * handshaking one only when nothing else can go.
     */
    struct bpf2socks_udp_client_session *victim = NULL;
    for (int pass = 0; pass < 2 && victim == NULL; ++pass) {
        for (struct bpf2socks_udp_client_session *candidate = state->lru_head;
             candidate != NULL;
             candidate = candidate->lru_next) {
            if (candidate->downlink_pending_count > 0U || candidate->downlink_waiting_budget) continue;
            if (pass == 0 && candidate->stage != BPF2SOCKS_UDP_SESSION_READY) continue;
            victim = candidate;
            break;
        }
    }
    if (victim == NULL) {
        errno = ENOBUFS;
        return NULL;
    }
    bpf2socks_udp_session_drop(state, victim);
    ++worker->udp_stats.udp_session_evictions;
    return alloc_session(state, worker);
}

struct bpf2socks_udp_client_session *bpf2socks_udp_session_get(
    struct bpf2socks_udp_state *state,
    const struct bpf2socks_udp_client_packet *packet,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_client_session *session) {
    if (session != NULL) {
        session->last_seen_ms = bpf2socks_now_ms();
        bpf2socks_udp_lru_touch(state, session);
        ++worker->udp_stats.udp_session_hits;
        ++worker->udp_stats.udp_associate_reuses;
        return session;
    }

    ++worker->udp_stats.udp_session_misses;
    bool local = bpf2socks_sockaddr_is_loopback(&packet->client_addr);
    /* Catch up on closes queued while unwatched before this session can match one. */
    if (local && !state->destroy_events_armed) {
        bpf2socks_udp_release_arm(state, worker, bpf2socks_now_ms());
        if (state->release_error) return NULL;
    }
    session = alloc_session(state, worker);
    if (session == NULL) return NULL;
    /* Zeroed by calloc on first use and by session_close on recycle. */
    session->tcp_fd = -1;
    session->udp_fd = -1;
    session->used = true;
    session->client_addr = packet->client_addr;
    session->client_addr_len = packet->client_addr_len;
    session->owner_uid = packet->owner_uid;
    session->token_lookup_mode = packet->token_lookup_mode;
    session->last_seen_ms = bpf2socks_now_ms();
    bool flow = worker->config->flow_metadata_token[0] != 0;
    if (!flow && bpf2socks_udp_associate_build_request(session) < 0) {
        bpf2socks_udp_session_close(state, session);
        session->free_next = state->free_sessions;
        state->free_sessions = session;
        return NULL;
    }
    if (!flow)
        session->tcp_fd = bpf2socks_udp_associate_open(
            (const struct sockaddr *)&worker->socks_addr, worker->socks_addr_len, &session->stage);
    if ((!flow && session->tcp_fd < 0) ||
        (flow && bpf2socks_udp_flow_open(state, worker, session) < 0)) {
        bpf2socks_udp_session_close(state, session);
        session->free_next = state->free_sessions;
        state->free_sessions = session;
        return NULL;
    }
    uint32_t bucket = session_bucket(&session->client_addr, session->client_addr_len);
    session->next = state->session_buckets[bucket];
    state->session_buckets[bucket] = session;
    lru_add_tail(state, session);
    if (!flow) bpf2socks_udp_handshake_add_tail(state, session, session->last_seen_ms);
    if (local) ++state->local_session_count;
    if (!flow && bpf2socks_udp_epoll_add_session_control(state, session, EPOLLOUT) < 0) {
        bpf2socks_udp_session_drop(state, session);
        return NULL;
    }
    bpf2socks_udp_release_note_new_session(state, session, session->last_seen_ms);
    return session;
}

/*
 * A SOCKS5 server that never answers the UDP ASSOCIATE handshake would
 * otherwise hold the session, and every datagram the client sends to it,
 * until the idle timeout. The connect timeout bounds the handshake, so
 * the client's next datagram opens a fresh association.
 */
void bpf2socks_udp_session_expire_handshakes(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    uint64_t now_ms) {
    uint64_t timeout_ms = worker->config->connect_timeout_milliseconds;
    while (state->handshake_head != NULL && now_ms != 0U &&
           now_ms - state->handshake_head->handshake_started_ms >= timeout_ms) {
        ++worker->udp_stats.udp_associate_timeouts;
        bpf2socks_udp_session_drop(state, state->handshake_head);
    }
}

void bpf2socks_udp_session_expire_idle(struct bpf2socks_udp_state *state, uint64_t now_ms) {
    if (now_ms == 0U) return;
    uint64_t timeout_ms = state->idle_timeout_ms;
    struct bpf2socks_udp_client_session *session = state->lru_head;
    while (session != NULL) {
        struct bpf2socks_udp_client_session *next = session->lru_next;
        if (!session->used || now_ms - session->last_seen_ms < timeout_ms) {
            break;
        }
        if (session->downlink_pending_count > 0U) {
            session = next;
            continue;
        }
        bpf2socks_udp_session_drop(state, session);
        session = next;
    }
}
