// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BRIDGE_UDP_PACKET_H
#define BPF2SOCKS_BRIDGE_UDP_PACKET_H

#include "core/token.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#define BPF2SOCKS_UDP_BUFFER_SIZE 65535U
#define BPF2SOCKS_MAX_SOCKS5_UDP_HEADER 92U

/* Bound of the stack arrays that hold one recvmmsg/sendmmsg batch. */
#define BPF2SOCKS_UDP_MAX_BATCH 64U

struct bpf2socks_udp_header {
    uint16_t source;
    uint16_t dest;
    uint16_t len;
    uint16_t check;
};

struct bpf2socks_udp_client_packet {
    struct sockaddr_storage client_addr;
    socklen_t client_addr_len;
    uint32_t owner_uid;
    int token_family;
    uint8_t token_addr[16];
    bool connected_udp_token;
    enum bpf2socks_token_lookup_mode token_lookup_mode;
    struct bpf2socks_sockaddr original_dst;
    uint8_t *payload;
    size_t payload_len;
};

#endif
