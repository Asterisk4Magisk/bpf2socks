// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_FASTPATH_UDP_H
#define BPF2SOCKS_FASTPATH_UDP_H

#include "fastpath/plan.h"
#include <stdint.h>
#include <sys/socket.h>

#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif

#define BPF2SOCKS_GSO_MIN 4U
struct bpf2socks_udp_client_session;
struct bpf2socks_udp_state;
struct bpf2socks_bridge_worker;

int bpf2socks_gso_send(int fd, struct mmsghdr *vec, unsigned int count, int flags);
int bpf2socks_gro_segment(struct msghdr *msg);
void bpf2socks_udp_select_session(const struct bpf2socks_fastpath *plan,
    struct bpf2socks_udp_client_session *session);
#define BPF2SOCKS_GRO_SEGMENTS 128U
int bpf2socks_gro_receive(struct bpf2socks_udp_state *state, struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_client_session *session, unsigned int count);

#endif
