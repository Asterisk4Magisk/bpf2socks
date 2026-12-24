// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BRIDGE_UDP_EVENTS_H
#define BPF2SOCKS_BRIDGE_UDP_EVENTS_H

#include <stdbool.h>
#include <stdint.h>

struct bpf2socks_udp_client_session;
struct bpf2socks_udp_downlink_channel;
struct bpf2socks_udp_state;

enum bpf2socks_udp_fd_kind {
    BPF2SOCKS_UDP_FD_LISTENER4,
    BPF2SOCKS_UDP_FD_LISTENER6,
    BPF2SOCKS_UDP_FD_SESSION_CONTROL,
    BPF2SOCKS_UDP_FD_SESSION_RELAY,
    BPF2SOCKS_UDP_FD_DNS_CONTROL,
    BPF2SOCKS_UDP_FD_DNS_RELAY,
    BPF2SOCKS_UDP_FD_DOWNLINK,
    BPF2SOCKS_UDP_FD_BUDGET_WAKE,
    BPF2SOCKS_UDP_FD_DESTROY_EVENTS,
};

struct bpf2socks_udp_fd_ref {
    enum bpf2socks_udp_fd_kind kind;
    int fd;
    uint64_t generation;
    struct bpf2socks_udp_client_session *session;
    struct bpf2socks_udp_downlink_channel *downlink;
    uint32_t dns_channel_index;
};

struct bpf2socks_udp_session_fd_refs {
    struct bpf2socks_udp_fd_ref control;
    struct bpf2socks_udp_fd_ref relay;
};

bool bpf2socks_udp_control_fd_is_healthy(int fd);
bool bpf2socks_udp_control_event_is_failure(int fd, uint32_t events);

int bpf2socks_udp_epoll_add_events(struct bpf2socks_udp_state *state, int fd, struct bpf2socks_udp_fd_ref *ref, uint32_t events);
int bpf2socks_udp_epoll_modify(struct bpf2socks_udp_state *state, int fd, struct bpf2socks_udp_fd_ref *ref, uint32_t events);
int bpf2socks_udp_epoll_add(struct bpf2socks_udp_state *state, int fd, struct bpf2socks_udp_fd_ref *ref);
void bpf2socks_udp_epoll_remove(struct bpf2socks_udp_state *state, int fd);
int bpf2socks_udp_epoll_add_session_control(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session, uint32_t events);
int bpf2socks_udp_epoll_switch_session_to_relay(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session);

#endif
