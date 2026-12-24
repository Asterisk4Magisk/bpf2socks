// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BRIDGE_UDP_REPLY_SOCKET_H
#define BPF2SOCKS_BRIDGE_UDP_REPLY_SOCKET_H

#include "bpf2socks.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct bpf2socks_udp_client_session;
struct bpf2socks_udp_reply_binding;

uint32_t bpf2socks_udp_checksum_add_bytes(uint32_t sum, const void *data, size_t len);
uint16_t bpf2socks_udp_checksum_fold(uint32_t sum);
int bpf2socks_udp_raw_send4(
    int fd,
    const struct bpf2socks_udp_client_session *session,
    const struct bpf2socks_udp_reply_binding *binding,
    const uint8_t *payload,
    size_t payload_len);
int bpf2socks_udp_raw_send6(
    int fd,
    const struct bpf2socks_udp_client_session *session,
    const struct bpf2socks_udp_reply_binding *binding,
    const uint8_t *payload,
    size_t payload_len);
int bpf2socks_udp_raw_reply_socket_create4(void);
int bpf2socks_udp_raw_reply_socket_create6(void);
int bpf2socks_udp_reply_socket_create(const struct bpf2socks_sockaddr *original, bool *raw_socket);

#endif
