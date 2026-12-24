// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "bridge/tcp/internal.h"
#include "core/token.h"

#include <arpa/inet.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>

static int fill_tcp_token_key(
    int client_fd,
    const struct sockaddr_storage *peer,
    struct bpf2socks_token_key *key) {
    struct sockaddr_storage local;
    socklen_t local_len = sizeof(local);
    if (getsockname(client_fd, (struct sockaddr *)&local, &local_len) != 0) return -1;
    memset(key, 0, sizeof(*key));
    key->protocol = BPF2SOCKS_PROTO_TCP;

    if (local.ss_family == AF_INET) {
        const struct sockaddr_in *addr = (const struct sockaddr_in *)&local;
        key->family = AF_INET;
        key->token_port = ntohs(addr->sin_port);
        memcpy(key->token_addr, &addr->sin_addr, 4U);
    } else if (local.ss_family == AF_INET6) {
        const struct sockaddr_in6 *addr = (const struct sockaddr_in6 *)&local;
        key->family = AF_INET6;
        key->token_port = ntohs(addr->sin6_port);
        memcpy(key->token_addr, &addr->sin6_addr, 16U);
    } else {
        errno = EAFNOSUPPORT;
        return -1;
    }

    if (peer->ss_family == AF_INET) {
        const struct sockaddr_in *peer_addr = (const struct sockaddr_in *)peer;
        key->client_port = ntohs(peer_addr->sin_port);
        memcpy(key->client_addr, &peer_addr->sin_addr, 4U);
    } else if (peer->ss_family == AF_INET6) {
        const struct sockaddr_in6 *peer_addr = (const struct sockaddr_in6 *)peer;
        key->client_port = ntohs(peer_addr->sin6_port);
        memcpy(key->client_addr, &peer_addr->sin6_addr, 16U);
    }
    return 0;
}

/* Loopback clients try the client-less key first; see bpf2socks_token_key_is_loopback. */
static int lookup_original_with_client_fallback(
    const struct bpf2socks_bridge_worker *worker,
    const struct bpf2socks_token_key *key,
    struct bpf2socks_original_dst *original,
    struct bpf2socks_bridge_stats *stats) {
    struct bpf2socks_token_key zero_client = *key;
    zero_client.client_port = 0U;
    memset(zero_client.client_addr, 0, sizeof(zero_client.client_addr));
    bool zero_first = bpf2socks_token_key_is_loopback(key);
    const struct bpf2socks_token_key *first = zero_first ? &zero_client : key;
    const struct bpf2socks_token_key *second = zero_first ? key : &zero_client;
    bool delete_failed = false;
    bpf2socks_take_fn take = worker->config->fastpath.take_tcp;
    if (take(worker->token_map_fd, first, original, &delete_failed) < 0 &&
        take(worker->token_map_fd, second, original, &delete_failed) < 0) {
        return -1;
    }
    if (delete_failed) ++stats->tcp_token_delete_failures;
    return 0;
}

int bpf2socks_tcp_original_dst(int client_fd, const struct sockaddr_storage *peer,
    struct bpf2socks_bridge_worker *worker, struct bpf2socks_sockaddr *dst, uint32_t *uid) {
    struct bpf2socks_token_key key;
    struct bpf2socks_original_dst original;
    if (fill_tcp_token_key(client_fd, peer, &key) < 0 ||
        lookup_original_with_client_fallback(worker, &key, &original, &worker->tcp_stats) < 0) {
        return -1;
    }
    *uid = original.uid;
    return bpf2socks_token_to_sockaddr(&original, dst);
}
