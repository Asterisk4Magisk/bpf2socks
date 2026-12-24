// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BRIDGE_UDP_REPLY_DOWNLINK_H
#define BPF2SOCKS_BRIDGE_UDP_REPLY_DOWNLINK_H

#include "bridge/udp/events.h"
#include "bridge/udp/packet.h"
#include "bridge/udp/reply/queue.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct bpf2socks_bridge_worker;
struct bpf2socks_udp_client_session;
struct bpf2socks_udp_reply_binding;
struct bpf2socks_udp_state;

struct bpf2socks_udp_downlink_batch {
    int fd;
    bool use_pktinfo;
    struct bpf2socks_udp_client_session *session;
    struct bpf2socks_udp_reply_binding *bindings[BPF2SOCKS_UDP_MAX_BATCH];
    const struct bpf2socks_udp_rx_msg *messages[BPF2SOCKS_UDP_MAX_BATCH];
    unsigned int count;
};

struct bpf2socks_udp_downlink_channel {
    struct bpf2socks_udp_downlink_channel *next;
    struct bpf2socks_udp_downlink_channel *retry_next;
    struct bpf2socks_udp_downlink_channel *older;
    struct bpf2socks_udp_downlink_channel *newer;
    uint64_t expires_ms;
    uint64_t retry_ms;
    uint32_t retry_delay_ms;
    struct bpf2socks_udp_fd_ref ref;
    struct bpf2socks_udp_downlink_queue queue;
    struct bpf2socks_udp_reply_binding *source_binding;
    int fd;
    int source_fd;
    uint64_t source_binding_generation;
    bool use_pktinfo;
    bool raw;
};

size_t bpf2socks_udp_downlink_slot_size(bool gro);
void bpf2socks_udp_downlink_release_reservation(struct bpf2socks_udp_state *state);
int bpf2socks_udp_downlink_reserve_slots(struct bpf2socks_udp_state *state, uint32_t *batch, size_t slot_bytes);

void bpf2socks_udp_downlink_set_waiting(struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session, bool waiting);

struct bpf2socks_udp_downlink_channel *bpf2socks_udp_downlink_find_channel(
    const struct bpf2socks_udp_client_session *session,
    const struct bpf2socks_udp_reply_binding *binding,
    int source_fd,
    bool use_pktinfo,
    bool raw);
int bpf2socks_udp_downlink_set_paused(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    bool paused);
void bpf2socks_udp_downlink_resume_budget_waiters(struct bpf2socks_udp_state *state);
void bpf2socks_udp_downlink_free_retired(struct bpf2socks_udp_state *state);
void bpf2socks_udp_downlink_release_session(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session);
int bpf2socks_udp_downlink_queue_packet(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    struct bpf2socks_udp_reply_binding *binding,
    const struct bpf2socks_udp_rx_msg *message,
    int source_fd,
    bool use_pktinfo,
    bool raw);
void bpf2socks_udp_downlink_batch_init(struct bpf2socks_udp_downlink_batch *batch);
void bpf2socks_udp_downlink_maintain(struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker, uint64_t now_ms);
int bpf2socks_udp_downlink_flush_channel(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_downlink_channel *channel);
int bpf2socks_udp_downlink_batch_flush(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_downlink_batch *batch,
    struct bpf2socks_bridge_worker *worker);
int bpf2socks_udp_downlink_batch_queue(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_downlink_batch *batch,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_client_session *session,
    struct bpf2socks_udp_reply_binding *binding,
    const struct bpf2socks_udp_rx_msg *message,
    int fd,
    bool use_pktinfo);

#endif
