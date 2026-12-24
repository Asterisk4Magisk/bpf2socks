// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "bridge/udp/reply/binding.h"
#include "bridge/internal.h"
#include "bridge/udp/packet.h"
#include "bridge/udp/reply/index.h"
#include "bridge/udp/reply/socket.h"
#include "bridge/udp/session.h"
#include "bridge/udp/state.h"
#include "core/log.h"
#include "core/token.h"
#include "core/util.h"

#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <unistd.h>

bool bpf2socks_udp_packet_needs_original_reply_socket(const struct bpf2socks_udp_client_packet *packet) {
    /* Local cgroup clients have a recvmsg hook to translate token replies.
     * Hotspot clients need replies sourced from the original destination. */
    return !packet->connected_udp_token && packet->token_lookup_mode == BPF2SOCKS_TOKEN_LOOKUP_FULL_CLIENT;
}

static void binding_lru_remove(struct bpf2socks_udp_state *state, struct bpf2socks_udp_reply_binding *binding) {
    if (state == NULL || binding == NULL) return;
    if (binding->lru_prev != NULL) binding->lru_prev->lru_next = binding->lru_next;
    if (binding->lru_next != NULL) binding->lru_next->lru_prev = binding->lru_prev;
    if (state->binding_lru_head == binding) state->binding_lru_head = binding->lru_next;
    if (state->binding_lru_tail == binding) state->binding_lru_tail = binding->lru_prev;
    binding->lru_prev = NULL;
    binding->lru_next = NULL;
}

static void binding_lru_add_tail(struct bpf2socks_udp_state *state, struct bpf2socks_udp_reply_binding *binding) {
    binding->lru_prev = state->binding_lru_tail;
    binding->lru_next = NULL;
    if (state->binding_lru_tail != NULL) state->binding_lru_tail->lru_next = binding;
    state->binding_lru_tail = binding;
    if (state->binding_lru_head == NULL) state->binding_lru_head = binding;
}

void bpf2socks_udp_binding_lru_touch(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_reply_binding *binding) {
    if (!state || !binding) return;
    if (state->binding_lru_tail != binding) {
        binding_lru_remove(state, binding);
        binding_lru_add_tail(state, binding);
    }
}

static struct bpf2socks_udp_reply_binding *alloc_binding(struct bpf2socks_udp_state *state) {
    struct bpf2socks_udp_reply_binding *binding = state->free_bindings;
    if (binding) {
        state->free_bindings = binding->free_next;
        binding->prev = NULL;
    } else if (state->bindings_initialized < state->binding_cap) {
        binding = &state->bindings[state->bindings_initialized++];
    } else {
        errno = ENOMEM;
        return NULL;
    }
    binding->reply_fd = -1;
    return binding;
}

void bpf2socks_udp_binding_close_reply(struct bpf2socks_udp_reply_binding *binding) {
    if (binding == NULL) return;
    if (binding->reply_fd >= 0) close(binding->reply_fd);
    binding->reply_fd = -1;
    binding->reply_raw = false;
    ++binding->reply_fd_generation;
}

void bpf2socks_udp_binding_set_reply(
    struct bpf2socks_udp_reply_binding *binding,
    int fd,
    bool reply_raw) {
    if (binding == NULL) return;
    binding->reply_fd = fd;
    binding->reply_raw = reply_raw;
    ++binding->reply_fd_generation;
}

static void release_binding(struct bpf2socks_udp_state *state, struct bpf2socks_udp_reply_binding *binding) {
    if (state == NULL || binding == NULL) return;
    bpf2socks_udp_binding_close_reply(binding);
    memset(binding, 0, sizeof(*binding));
    binding->reply_fd = -1;
    binding->free_next = state->free_bindings;
    state->free_bindings = binding;
}

void bpf2socks_udp_binding_set_connected(struct bpf2socks_udp_reply_binding *binding, bool connected) {
    if (binding->connected_udp_token == connected) return;
    binding->connected_udp_token = connected;
    if (connected) ++binding->owner->connected_binding_count;
    else --binding->owner->connected_binding_count;
}

void bpf2socks_udp_binding_destroy(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_reply_binding *binding) {
    (void)bpf2socks_udp_binding_index_remove(&state->binding_index, binding);
    bpf2socks_udp_binding_set_connected(binding, false);
    if (binding->prev) binding->prev->next = binding->next;
    else binding->owner->bindings = binding->next;
    if (binding->next) binding->next->prev = binding->prev;
    binding_lru_remove(state, binding);
    --state->binding_count;
    release_binding(state, binding);
}

static int ensure_binding_capacity(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker) {
    while (state->binding_count >= state->binding_cap) {
        struct bpf2socks_udp_reply_binding *binding = state->binding_lru_head;
        while (binding && binding->downlink_pending_count) binding = binding->lru_next;
        if (!binding) {
            errno = ENOMEM;
            return -1;
        }
        bpf2socks_udp_binding_destroy(state, binding);
        ++worker->udp_stats.udp_binding_evictions;
    }
    return 0;
}

struct bpf2socks_udp_reply_binding *bpf2socks_udp_binding_find(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    const struct bpf2socks_sockaddr *original,
    struct bpf2socks_bridge_worker *worker) {
    if (state == NULL || session == NULL || original == NULL) return NULL;
    uint64_t collision_steps = 0U;
    struct bpf2socks_udp_reply_binding *binding = bpf2socks_udp_binding_index_find(
        &state->binding_index,
        session,
        original,
        &collision_steps);
    if (worker != NULL) {
        ++worker->udp_stats.udp_binding_hash_lookups;
        worker->udp_stats.udp_binding_hash_collision_steps += collision_steps;
    }
    return binding;
}

static struct bpf2socks_udp_reply_binding *create_binding(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    const struct bpf2socks_sockaddr *original,
    const uint8_t *token_addr,
    size_t token_addr_len,
    bool connected_udp_token,
    bool needs_original_reply_socket,
    bool fullcone,
    struct bpf2socks_bridge_worker *worker) {
    if (ensure_binding_capacity(state, worker) < 0) return NULL;
    struct bpf2socks_udp_reply_binding *binding = alloc_binding(state);
    if (binding == NULL) return NULL;
    binding->original_dst = *original;
    if (token_addr != NULL && token_addr_len > 0U) {
        if (token_addr_len > sizeof(binding->token_addr)) token_addr_len = sizeof(binding->token_addr);
        memcpy(binding->token_addr, token_addr, token_addr_len);
    }
    binding->last_seen_ms = bpf2socks_now_ms();
    if (needs_original_reply_socket) {
        bool reply_raw = false;
        int reply_fd = bpf2socks_udp_reply_socket_create(original, &reply_raw);
        if (reply_fd < 0) {
            BPF2SOCKS_LOG_THROTTLED("failed to create UDP original reply socket: errno=%d", errno);
            release_binding(state, binding);
            return NULL;
        }
        bpf2socks_udp_binding_set_reply(binding, reply_fd, reply_raw);
    }
    binding->used = true;
    binding->owner = session;
    if (bpf2socks_udp_binding_index_insert(&state->binding_index, binding) != 0) {
        release_binding(state, binding);
        return NULL;
    }
    binding->next = session->bindings;
    if (binding->next) binding->next->prev = binding;
    session->bindings = binding;
    bpf2socks_udp_binding_set_connected(binding, connected_udp_token);
    binding_lru_add_tail(state, binding);
    ++state->binding_count;
    ++worker->udp_stats.udp_reply_binding_creates;
    if (fullcone) ++worker->udp_stats.udp_fullcone_binding_creates;
    return binding;
}

struct bpf2socks_udp_reply_binding *bpf2socks_udp_binding_create_for_packet(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    const struct bpf2socks_udp_client_packet *packet,
    struct bpf2socks_bridge_worker *worker) {
    return create_binding(
        state,
        session,
        &packet->original_dst,
        packet->token_addr,
        packet->token_family == AF_INET6 ? 16U : 4U,
        packet->connected_udp_token,
        bpf2socks_udp_packet_needs_original_reply_socket(packet),
        false,
        worker);
}

struct bpf2socks_udp_reply_binding *bpf2socks_udp_binding_create_fullcone(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    const struct bpf2socks_sockaddr *remote,
    struct bpf2socks_bridge_worker *worker) {
    return create_binding(
        state,
        session,
        remote,
        NULL,
        0U,
        false,
        remote->family == AF_INET || remote->family == AF_INET6,
        true,
        worker);
}

bool bpf2socks_udp_binding_has_token(const struct bpf2socks_udp_reply_binding *binding) {
    static const uint8_t no_token[16];
    return memcmp(binding->token_addr, no_token, sizeof(no_token)) != 0;
}

/*
 * A reply addressed by domain (SOCKS5 ATYP 3) answers a datagram the client
 * sent to an address the server mapped to that domain, such as a FakeIP.
 * Take the most recently used client-created binding with the same port.
 */
struct bpf2socks_udp_reply_binding *bpf2socks_udp_binding_find_by_domain_port(
    struct bpf2socks_udp_client_session *session,
    uint16_t port) {
    struct bpf2socks_udp_reply_binding *best = NULL;
    for (struct bpf2socks_udp_reply_binding *binding = session->bindings;
         binding != NULL;
         binding = binding->next) {
        if (!binding->used || binding->original_dst.port != port || !bpf2socks_udp_binding_has_token(binding)) {
            continue;
        }
        if (best == NULL || binding->last_seen_ms > best->last_seen_ms) best = binding;
    }
    return best;
}

void bpf2socks_udp_binding_expire_idle(struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker, uint64_t now_ms) {
    if (now_ms == 0U) return;
    uint64_t timeout_ms = state->idle_timeout_ms;
    struct bpf2socks_udp_reply_binding *binding = state->binding_lru_head;
    while (binding != NULL) {
        struct bpf2socks_udp_reply_binding *next = binding->lru_next;
        if (!binding->used || now_ms - binding->last_seen_ms < timeout_ms) break;
        if (binding->downlink_pending_count > 0U) {
            binding = next;
            continue;
        }
        bpf2socks_udp_binding_destroy(state, binding);
        ++worker->udp_stats.udp_binding_evictions;
        binding = next;
    }
}
