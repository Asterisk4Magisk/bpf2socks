// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BRIDGE_UDP_DNS_CHANNEL_H
#define BPF2SOCKS_BRIDGE_UDP_DNS_CHANNEL_H

#include "bridge/udp/events.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

struct bpf2socks_bridge_worker;
struct bpf2socks_udp_state;

#define BPF2SOCKS_DNS_CHANNELS_PER_WORKER 2U
#define BPF2SOCKS_DNS_MAX_TRANSACTIONS_PER_WORKER 8192U
#define BPF2SOCKS_DNS_CHANNEL_REBUILD_DELAY_MILLISECONDS 1000ULL
#define BPF2SOCKS_DNS_MAX_EXPIRE_PER_LOOP 64U
#define BPF2SOCKS_DNS_HANDSHAKE_TIMEOUT_MILLISECONDS 10000U

enum bpf2socks_udp_dns_stage {
    BPF2SOCKS_UDP_DNS_IDLE,
    BPF2SOCKS_UDP_DNS_CONNECTING,
    BPF2SOCKS_UDP_DNS_HELLO_WRITE,
    BPF2SOCKS_UDP_DNS_HELLO_READ,
    BPF2SOCKS_UDP_DNS_ASSOC_WRITE,
    BPF2SOCKS_UDP_DNS_ASSOC_READ,
    BPF2SOCKS_UDP_DNS_READY,
};

struct bpf2socks_udp_dns_channel {
    uint32_t index;
    int tcp_fd;
    int udp_fd;
    bool available;
    enum bpf2socks_udp_dns_stage stage;
    uint64_t stage_started_ms;
    uint64_t next_rebuild_ms;
    uint8_t write_buf[4 + 16 + 2];
    size_t write_len;
    size_t write_offset;
    uint8_t read_buf[4 + 1 + 255 + 2];
    size_t read_len;
    uint16_t relay_port;
    bool relay_port_claimed;
    struct sockaddr_storage relay_addr;
    socklen_t relay_addr_len;
    bool relay_connected;
    struct bpf2socks_udp_fd_ref control_ref;
    struct bpf2socks_udp_fd_ref relay_ref;
};

struct bpf2socks_udp_dns_channel *bpf2socks_udp_dns_select_channel(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    uint64_t now_ms,
    bool *batch_ready);

void bpf2socks_udp_dns_close_channel(struct bpf2socks_udp_state *state, struct bpf2socks_udp_dns_channel *channel, uint64_t now_ms);

void bpf2socks_udp_dns_control_event(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_dns_channel *channel,
    uint32_t events,
    uint64_t now_ms);
void bpf2socks_udp_dns_expire_handshakes(
    struct bpf2socks_udp_state *state,
    uint64_t now_ms);

#endif
