// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BRIDGE_UDP_RELEASE_H
#define BPF2SOCKS_BRIDGE_UDP_RELEASE_H

#include <stdint.h>

struct bpf2socks_bridge_worker;
struct bpf2socks_udp_client_session;
struct bpf2socks_udp_state;

void bpf2socks_udp_release_handle_events(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    uint64_t now_ms);
void bpf2socks_udp_release_arm(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    uint64_t now_ms);
void bpf2socks_udp_release_disarm_if_idle(struct bpf2socks_udp_state *state);
void bpf2socks_udp_release_note_new_session(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_udp_client_session *session,
    uint64_t now_ms);
void bpf2socks_udp_release_retry(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    uint64_t now_ms);

#endif
