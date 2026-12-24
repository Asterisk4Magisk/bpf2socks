// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BRIDGE_PROTOCOL_DATAGRAM_H
#define BPF2SOCKS_BRIDGE_PROTOCOL_DATAGRAM_H

#include "bpf2socks.h"

#include <stddef.h>
#include <sys/socket.h>

struct mmsghdr;

int bpf2socks_bridge_udp_sendmmsg(bpf2socks_send_fn send_batch, int fd, const struct sockaddr *relay, socklen_t relay_len,
    const struct bpf2socks_udp_tx_msg *messages, unsigned int count, const char *token);
void bpf2socks_udp_decode(struct bpf2socks_udp_rx_msg *m, uint8_t *packet, size_t len, const char *token);
/* Each slot has one iovec. Malformed datagrams set only that message's error. */
int bpf2socks_bridge_udp_recvmmsg(int fd, struct bpf2socks_udp_rx_msg *messages, unsigned int count,
    struct mmsghdr *vec, const char *token);

#endif
