// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BRIDGE_UDP_DNS_RELAY_H
#define BPF2SOCKS_BRIDGE_UDP_DNS_RELAY_H

#include "bpf2socks.h"

#include <stdbool.h>
#include <stdint.h>

struct bpf2socks_bridge_worker;
struct bpf2socks_dns_packet_info;
struct bpf2socks_dns_transaction;
struct bpf2socks_udp_client_packet;
struct bpf2socks_udp_dns_channel;
struct bpf2socks_udp_state;
struct mmsghdr;

bool bpf2socks_udp_dns_is_candidate(
    const struct bpf2socks_runtime_config *config,
    const struct bpf2socks_udp_client_packet *packet);

void bpf2socks_udp_dns_expire_transactions(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    uint64_t now_ms);

int bpf2socks_udp_dns_prepare_query(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_client_packet *packet,
    const struct bpf2socks_dns_packet_info *info,
    uint64_t now_ms,
    bool *batch_ready,
    struct bpf2socks_dns_transaction **out_tx,
    struct bpf2socks_udp_tx_msg *out_message);
void bpf2socks_udp_dns_flush_outgoing(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_dns_transaction **transactions,
    struct bpf2socks_udp_tx_msg *messages,
    unsigned int count);
void bpf2socks_udp_dns_handle_upstream(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_dns_channel *channel,
    struct mmsghdr *upstream);

#endif
