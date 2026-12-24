// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_FASTPATH_URING_URING_H
#define BPF2SOCKS_FASTPATH_URING_URING_H

#include <stdbool.h>

struct bpf2socks_bridge_worker;
struct bpf2socks_runtime_config;
struct bpf2socks_udp_client_session;
struct bpf2socks_udp_state;
struct bpf2socks_uring;

bool bpf2socks_uring_probe(const struct bpf2socks_runtime_config *config);
void bpf2socks_uring_open(struct bpf2socks_udp_state *state, unsigned int workers);
void bpf2socks_uring_close(struct bpf2socks_udp_state *state);
int bpf2socks_uring_subscribe(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session);
void bpf2socks_uring_cancel(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session);
int bpf2socks_uring_wait(struct bpf2socks_udp_state *state, int timeout);
int bpf2socks_uring_dispatch(struct bpf2socks_udp_state *state, struct bpf2socks_bridge_worker *worker);

#endif
