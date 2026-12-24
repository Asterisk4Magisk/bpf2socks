// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BRIDGE_UDP_REPLY_BINDING_H
#define BPF2SOCKS_BRIDGE_UDP_REPLY_BINDING_H

#include "bpf2socks.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct bpf2socks_bridge_worker;
struct bpf2socks_udp_client_packet;
struct bpf2socks_udp_client_session;
struct bpf2socks_udp_state;

struct bpf2socks_udp_reply_binding {
    bool used;
    struct bpf2socks_sockaddr original_dst;
    uint8_t token_addr[16];
    bool connected_udp_token;
    int reply_fd;
    bool reply_raw;
    uint64_t reply_fd_generation;
    uint64_t last_seen_ms;
    size_t downlink_pending_count;
    struct bpf2socks_udp_client_session *owner;
    struct bpf2socks_udp_reply_binding *next;
    struct bpf2socks_udp_reply_binding *lru_prev;
    struct bpf2socks_udp_reply_binding *lru_next;
    union {
        struct bpf2socks_udp_reply_binding *prev;      /* linked to owner */
        struct bpf2socks_udp_reply_binding *free_next; /* on the free list */
    };
    struct bpf2socks_udp_reply_binding *hash_next;
};

bool bpf2socks_udp_packet_needs_original_reply_socket(const struct bpf2socks_udp_client_packet *packet);

void bpf2socks_udp_binding_lru_touch(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_reply_binding *binding);
void bpf2socks_udp_binding_close_reply(struct bpf2socks_udp_reply_binding *binding);
void bpf2socks_udp_binding_set_reply(
    struct bpf2socks_udp_reply_binding *binding,
    int fd,
    bool reply_raw);

void bpf2socks_udp_binding_set_connected(struct bpf2socks_udp_reply_binding *binding, bool connected);
void bpf2socks_udp_binding_destroy(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_reply_binding *binding);

struct bpf2socks_udp_reply_binding *bpf2socks_udp_binding_find(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    const struct bpf2socks_sockaddr *original,
    struct bpf2socks_bridge_worker *worker);
struct bpf2socks_udp_reply_binding *bpf2socks_udp_binding_create_for_packet(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    const struct bpf2socks_udp_client_packet *packet,
    struct bpf2socks_bridge_worker *worker);
struct bpf2socks_udp_reply_binding *bpf2socks_udp_binding_create_fullcone(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    const struct bpf2socks_sockaddr *remote,
    struct bpf2socks_bridge_worker *worker);
bool bpf2socks_udp_binding_has_token(const struct bpf2socks_udp_reply_binding *binding);
struct bpf2socks_udp_reply_binding *bpf2socks_udp_binding_find_by_domain_port(
    struct bpf2socks_udp_client_session *session,
    uint16_t port);

void bpf2socks_udp_binding_expire_idle(struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker, uint64_t now_ms);

#endif
