// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BRIDGE_UDP_ASSOCIATE_H
#define BPF2SOCKS_BRIDGE_UDP_ASSOCIATE_H

#include "bridge/udp/session.h"

#include <stdbool.h>
#include <stdint.h>
#include <sys/socket.h>

struct bpf2socks_bridge_worker;
struct bpf2socks_udp_state;

int bpf2socks_udp_flow_open(struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker, struct bpf2socks_udp_client_session *session);
int bpf2socks_udp_associate_build_request(struct bpf2socks_udp_client_session *session);
int bpf2socks_udp_associate_open(
    const struct sockaddr *socks_addr,
    socklen_t socks_addr_len,
    enum bpf2socks_udp_session_stage *stage);
bool bpf2socks_udp_relay_connect(int udp_fd, const struct sockaddr_storage *relay_addr, socklen_t relay_addr_len);
const struct sockaddr *bpf2socks_udp_relay_destination(
    const struct sockaddr_storage *relay_addr,
    bool relay_connected);
int bpf2socks_udp_relay_send_batch(
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_client_session *session,
    struct bpf2socks_udp_tx_msg *messages,
    unsigned int count);
uint16_t bpf2socks_udp_sockaddr_port(const struct sockaddr_storage *addr);
bool bpf2socks_udp_relay_port_needs_claim(const struct bpf2socks_bridge_worker *worker, uint16_t relay_port);
int bpf2socks_udp_associate_advance(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_client_session *session,
    uint32_t events);

#endif
