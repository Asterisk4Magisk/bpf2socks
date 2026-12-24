// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BRIDGE_UDP_SESSION_H
#define BPF2SOCKS_BRIDGE_UDP_SESSION_H

#include "core/token.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

struct bpf2socks_bridge_worker;
struct bpf2socks_udp_client_packet;
struct bpf2socks_udp_downlink_channel;
struct bpf2socks_udp_reply_binding;
struct bpf2socks_udp_state;

#define BPF2SOCKS_SESSION_HASH_BUCKETS 4096U

struct bpf2socks_udp_pending_packet {
    struct bpf2socks_sockaddr original_dst;
    uint8_t *payload;
    size_t payload_len;
    size_t allocation_bytes;
    struct bpf2socks_udp_pending_packet *next;
};

enum bpf2socks_udp_session_stage {
    BPF2SOCKS_UDP_SESSION_UNUSED,
    BPF2SOCKS_UDP_SESSION_CONNECTING,
    BPF2SOCKS_UDP_SESSION_ASSOC_WRITE,
    BPF2SOCKS_UDP_SESSION_ASSOC_READ_HELLO,
    BPF2SOCKS_UDP_SESSION_ASSOC_READ_RESPONSE,
    BPF2SOCKS_UDP_SESSION_READY,
};

struct bpf2socks_udp_client_session {
    bool used;
    enum bpf2socks_udp_session_stage stage;
    enum bpf2socks_token_lookup_mode token_lookup_mode;
    struct sockaddr_storage client_addr;
    socklen_t client_addr_len;
    uint32_t owner_uid;
    int tcp_fd;
    int udp_fd;
    struct sockaddr_storage relay_addr;
    socklen_t relay_addr_len;
    /* udp_fd is connect()ed to relay_addr: send without a destination. */
    bool relay_connected;
    bpf2socks_send_fn send_relay;
    bpf2socks_send_fn send_client;
    bool gro;
    bool ring_relay;
    bool receiving;
    uint32_t connected_binding_count;
    uint64_t last_seen_ms;
    /* Relay port owned in the registry while relay_port_claimed. */
    uint16_t relay_port;
    bool relay_port_claimed;
    uint8_t associate_retries;
    /* 0: no check. NO_DEADLINE: resume the check when downlink drains. */
    uint64_t release_retry_ms;
    uint8_t associate_write_buf[32];
    size_t associate_write_len;
    size_t associate_write_offset;
    uint8_t associate_read_buf[4 + 255 + 2];
    size_t associate_read_len;
    size_t associate_read_expected;
    struct bpf2socks_udp_pending_packet *pending_head;
    struct bpf2socks_udp_pending_packet *pending_tail;
    struct bpf2socks_udp_downlink_channel *downlink_channels;
    size_t downlink_pending_count;
    bool downlink_paused;
    bool downlink_waiting_budget;
    struct bpf2socks_udp_reply_binding *bindings;
    struct bpf2socks_udp_client_session *next;
    struct bpf2socks_udp_client_session *lru_prev;
    struct bpf2socks_udp_client_session *lru_next;
    struct bpf2socks_udp_client_session *free_next;
    /* Sessions still in the SOCKS5 handshake, oldest first, for its deadline. */
    uint64_t handshake_started_ms;
    bool handshake_linked;
    struct bpf2socks_udp_client_session *handshake_prev;
    struct bpf2socks_udp_client_session *handshake_next;
};

void bpf2socks_udp_lru_touch(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session);
void bpf2socks_udp_handshake_add_tail(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    uint64_t now_ms);
void bpf2socks_udp_handshake_remove(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session);

size_t bpf2socks_udp_session_index(const struct bpf2socks_udp_state *state, const struct bpf2socks_udp_client_session *session);

void bpf2socks_udp_session_release_pending(struct bpf2socks_udp_state *state, struct bpf2socks_udp_pending_packet *packet);
int bpf2socks_udp_session_queue_pending(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    const struct bpf2socks_sockaddr *original_dst,
    const uint8_t *payload,
    size_t payload_len,
    size_t payload_cap);
void bpf2socks_udp_session_close(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session);
struct bpf2socks_udp_client_session *bpf2socks_udp_session_find(
    struct bpf2socks_udp_state *state,
    const struct bpf2socks_udp_client_packet *packet,
    const struct bpf2socks_udp_client_session *previous);
void bpf2socks_udp_session_drop(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session);
void bpf2socks_udp_session_control_event(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    uint32_t events);

struct bpf2socks_udp_client_session *bpf2socks_udp_session_get(
    struct bpf2socks_udp_state *state,
    const struct bpf2socks_udp_client_packet *packet,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_client_session *session);
void bpf2socks_udp_session_expire_handshakes(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    uint64_t now_ms);
void bpf2socks_udp_session_expire_idle(struct bpf2socks_udp_state *state, uint64_t now_ms);

#endif
