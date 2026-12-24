// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BRIDGE_UDP_RELAY_H
#define BPF2SOCKS_BRIDGE_UDP_RELAY_H

#include "bpf2socks.h"

#include <stdbool.h>
#include <stddef.h>

struct bpf2socks_bridge_worker;
struct bpf2socks_udp_client_session;
struct bpf2socks_udp_state;
struct mmsghdr;

void bpf2socks_udp_handle_client_packets(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    int listener_fd,
    struct mmsghdr *vec,
    size_t control_size);
void bpf2socks_udp_handle_upstream_packets(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_client_session *session,
    struct mmsghdr *upstream);

bool bpf2socks_udp_relay_skip_unusable(
    struct bpf2socks_bridge_worker *worker,
    const struct bpf2socks_udp_rx_msg *message);

int bpf2socks_udp_receive_error(struct bpf2socks_bridge_worker *worker, int error);

int bpf2socks_udp_forward_replies(struct bpf2socks_udp_state *state, struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_client_session *session, struct bpf2socks_udp_rx_msg *messages, int received);

#endif
