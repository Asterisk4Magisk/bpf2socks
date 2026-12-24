// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BRIDGE_UDP_TOKEN_H
#define BPF2SOCKS_BRIDGE_UDP_TOKEN_H

#include "core/token.h"

#include <stdint.h>
#include <sys/socket.h>

struct bpf2socks_bridge_worker;
struct bpf2socks_udp_client_packet;
struct bpf2socks_udp_client_session;
struct bpf2socks_udp_state;
struct msghdr;

/*
 * Per-worker cache of token map lookups. Tokens are stable per connected UDP
 * socket, per TC hotspot flow, and per flow for sendmsg() tokens, so most
 * datagrams can skip the bpf() syscall. A short lifetime bounds how long a
 * token that the kernel evicted and reassigned could be misresolved.
 */
#define BPF2SOCKS_UDP_TOKEN_CACHE_SIZE 4096U
#define BPF2SOCKS_UDP_TOKEN_CACHE_TTL_MILLISECONDS 1000U
#define BPF2SOCKS_UDP_TOKEN_NOTICES_PER_SECOND 64U

struct bpf2socks_udp_token_cache_entry {
    struct bpf2socks_token_key key;
    struct bpf2socks_original_dst original;
    uint64_t expires_ms;
    enum bpf2socks_token_lookup_mode mode;
};

int bpf2socks_udp_token_lookup_original(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_client_packet *packet,
    const struct bpf2socks_udp_client_session *session,
    uint64_t now_ms);
void bpf2socks_udp_token_notify_unknown(
    struct bpf2socks_udp_state *state,
    const struct bpf2socks_runtime_config *config,
    const struct bpf2socks_udp_client_packet *packet,
    uint64_t now_ms);
void bpf2socks_udp_token_forget_client(struct bpf2socks_udp_state *state, uint16_t listen_port,
    const struct bpf2socks_udp_client_session *session);
int bpf2socks_udp_token_parse_cmsgs(
    struct msghdr *msg,
    struct bpf2socks_udp_client_packet *packet);

#endif
