// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "bridge/udp/token.h"
#include "bpf/syscall.h"
#include "bridge/internal.h"
#include "bridge/udp/packet.h"
#include "bridge/udp/reply/binding.h"
#include "bridge/udp/reply/socket.h"
#include "bridge/udp/session.h"
#include "bridge/udp/state.h"
#include "core/log.h"
#include "core/socket_util.h"
#include "core/token.h"
#include "core/util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Original destinations of client datagrams: token map lookups and their cache. */

static struct bpf2socks_udp_token_cache_entry *udp_token_cache_slot(
    struct bpf2socks_udp_state *state,
    const struct bpf2socks_token_key *key) {
    if (state->token_cache == NULL) {
        state->token_cache = calloc(BPF2SOCKS_UDP_TOKEN_CACHE_SIZE, sizeof(*state->token_cache));
        if (state->token_cache == NULL) return NULL;
    }
    uint32_t hash = bpf2socks_hash_bytes(key, sizeof(*key));
    return &state->token_cache[hash & (BPF2SOCKS_UDP_TOKEN_CACHE_SIZE - 1U)];
}

static void fill_udp_token_key(struct bpf2socks_token_key *key, const struct sockaddr_storage *client_addr,
    int family, const uint8_t *token_addr, uint16_t listen_port) {
    memset(key, 0, sizeof(*key));
    key->family = (uint8_t)family;
    key->protocol = BPF2SOCKS_PROTO_UDP;
    key->token_port = listen_port;
    memcpy(key->token_addr, token_addr, family == AF_INET6 ? 16U : 4U);
    if (client_addr->ss_family == AF_INET) {
        const struct sockaddr_in *client = (const struct sockaddr_in *)client_addr;
        key->client_port = ntohs(client->sin_port);
        memcpy(key->client_addr, &client->sin_addr, 4);
    } else if (client_addr->ss_family == AF_INET6) {
        const struct sockaddr_in6 *client = (const struct sockaddr_in6 *)client_addr;
        key->client_port = ntohs(client->sin6_port);
        memcpy(key->client_addr, &client->sin6_addr, 16);
    }
}

/* Only connected sockets keep sending to the same token after its LRU
 * entry is evicted. Check their binding before trusting a reassigned key. */
static const struct bpf2socks_udp_reply_binding *connected_binding(
    struct bpf2socks_udp_state *state, const struct bpf2socks_udp_client_session *session,
    const struct bpf2socks_udp_client_packet *packet) {
    for (; session; session = bpf2socks_udp_session_find(state, packet, session)) {
        if (!session->connected_binding_count) continue;
        for (const struct bpf2socks_udp_reply_binding *b = session->bindings; b; b = b->next) {
            if (b->connected_udp_token && b->original_dst.family == packet->token_family &&
                memcmp(b->token_addr, packet->token_addr, packet->token_family == AF_INET6 ? 16U : 4U) == 0)
                return b;
        }
    }
    return NULL;
}

static int verify_connected_token(int map_fd, struct bpf2socks_token_key key,
    const struct bpf2socks_udp_reply_binding *binding, struct bpf2socks_original_dst *original, bool missing) {
    struct bpf2socks_original_dst expected = {
        .family = binding->original_dst.family,
        .protocol = BPF2SOCKS_PROTO_UDP,
        .port = binding->original_dst.port,
        .flags = BPF2SOCKS_ORIGINAL_DST_FLAG_CONNECTED_UDP,
        .uid = binding->owner->owner_uid,
    };
    memcpy(expected.addr, binding->original_dst.addr, sizeof(expected.addr));
    if (missing) {
        key.client_port = 0;
        memset(key.client_addr, 0, sizeof(key.client_addr));
        if (bpf2socks_bpf_map_insert(map_fd, &key, &expected) == 0) {
            *original = expected;
            return 0;
        }
        /* A concurrent publisher may have won the key after the miss. */
        if (errno != EEXIST || bpf2socks_bpf_map_lookup(map_fd, &key, original) < 0) return -1;
    }
    if (memcmp(original, &expected, sizeof(expected)) == 0) return 0;
    errno = ESTALE;
    return -1;
}

int bpf2socks_udp_token_lookup_original(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_client_packet *packet,
    const struct bpf2socks_udp_client_session *session,
    uint64_t now_ms) {
    struct bpf2socks_token_key key;
    struct bpf2socks_original_dst original;
    fill_udp_token_key(&key, &packet->client_addr, packet->token_family, packet->token_addr, worker->config->listen_port);
    struct bpf2socks_udp_token_cache_entry *cached = udp_token_cache_slot(state, &key);
    if (cached != NULL && cached->expires_ms > now_ms &&
        memcmp(&cached->key, &key, sizeof(key)) == 0) {
        packet->token_lookup_mode = cached->mode;
        packet->connected_udp_token =
            (cached->original.flags & BPF2SOCKS_ORIGINAL_DST_FLAG_CONNECTED_UDP) != 0U;
        packet->owner_uid = cached->original.uid;
        return bpf2socks_token_to_sockaddr(&cached->original, &packet->original_dst);
    }
    struct bpf2socks_token_lookup_trace trace;
    int lookup_result = bpf2socks_token_lookup_udp(
            worker->token_map_fd,
            &key,
            session ? session->token_lookup_mode : BPF2SOCKS_TOKEN_LOOKUP_UNKNOWN,
            &original,
            &trace);
    worker->udp_stats.udp_token_lookup_full_attempts += trace.full_client_attempts;
    worker->udp_stats.udp_token_lookup_zero_attempts += trace.zero_client_attempts;
    if (trace.matched_mode == BPF2SOCKS_TOKEN_LOOKUP_FULL_CLIENT) {
        ++worker->udp_stats.udp_token_lookup_full_hits;
    } else if (trace.matched_mode == BPF2SOCKS_TOKEN_LOOKUP_ZERO_CLIENT) {
        ++worker->udp_stats.udp_token_lookup_zero_hits;
    }
    if (trace.full_client_attempts != 0U && trace.zero_client_attempts != 0U) {
        ++worker->udp_stats.udp_token_lookup_fallbacks;
    }
    if (lookup_result < 0 && errno != ENOENT) return -1;
    if (trace.matched_mode != BPF2SOCKS_TOKEN_LOOKUP_FULL_CLIENT) {
        const struct bpf2socks_udp_reply_binding *binding = connected_binding(state, session, packet);
        if (binding) {
            if (verify_connected_token(worker->token_map_fd, key, binding, &original, lookup_result < 0) < 0)
                return -1;
            trace.matched_mode = BPF2SOCKS_TOKEN_LOOKUP_ZERO_CLIENT;
        } else if (lookup_result < 0) {
            return -1;
        }
    }
    packet->token_lookup_mode = trace.matched_mode;
    packet->connected_udp_token =
        (original.flags & BPF2SOCKS_ORIGINAL_DST_FLAG_CONNECTED_UDP) != 0U;
    if (cached != NULL && now_ms != 0U) {
        cached->key = key;
        cached->original = original;
        cached->mode = trace.matched_mode;
        cached->expires_ms = now_ms + BPF2SOCKS_UDP_TOKEN_CACHE_TTL_MILLISECONDS;
    }
    packet->owner_uid = original.uid;
    return bpf2socks_token_to_sockaddr(&original, &packet->original_dst);
}

/*
 * A local datagram whose token is unknown cannot be forwarded: its token was
 * evicted with its session, or it predates this bridge instance. Answer it
 * with an ICMP port unreachable that quotes the datagram, which the kernel
 * maps back to the sending socket: a connected socket then fails with
 * ECONNREFUSED and its application reconnects instead of waiting on a
 * silent black hole. Unconnected sockets ignore the error.
 */
void bpf2socks_udp_token_notify_unknown(
    struct bpf2socks_udp_state *state,
    const struct bpf2socks_runtime_config *config,
    const struct bpf2socks_udp_client_packet *packet,
    uint64_t now_ms) {
    if (!bpf2socks_sockaddr_is_loopback(&packet->client_addr) ||
        packet->client_addr.ss_family != packet->token_family) {
        return;
    }
    if (now_ms - state->token_notice_window_ms >= 1000U) {
        state->token_notice_window_ms = now_ms;
        state->token_notice_count = 0U;
    }
    if (state->token_notice_count >= BPF2SOCKS_UDP_TOKEN_NOTICES_PER_SECOND) return;
    ++state->token_notice_count;
    size_t quoted_len = packet->payload_len;
    if (quoted_len > UINT16_MAX - 48U) quoted_len = UINT16_MAX - 48U;

    if (packet->client_addr.ss_family == AF_INET) {
        if (state->token_notice4_fd < 0) {
            state->token_notice4_fd = socket(AF_INET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_ICMP);
            if (state->token_notice4_fd < 0) return;
        }
        const struct sockaddr_in *client = (const struct sockaddr_in *)&packet->client_addr;
        uint8_t message[8U + sizeof(struct iphdr) + sizeof(struct bpf2socks_udp_header)];
        memset(message, 0, sizeof(message));
        message[0] = 3U; /* destination unreachable */
        message[1] = 3U; /* port unreachable */
        struct iphdr *ip = (struct iphdr *)(message + 8U);
        ip->version = 4;
        ip->ihl = sizeof(*ip) / 4U;
        ip->ttl = 64;
        ip->protocol = IPPROTO_UDP;
        ip->tot_len = htons((uint16_t)(sizeof(*ip) + sizeof(struct bpf2socks_udp_header) + quoted_len));
        ip->saddr = client->sin_addr.s_addr;
        memcpy(&ip->daddr, packet->token_addr, 4U);
        ip->check = htons(bpf2socks_udp_checksum_fold(bpf2socks_udp_checksum_add_bytes(0, ip, sizeof(*ip))));
        struct bpf2socks_udp_header *udp = (struct bpf2socks_udp_header *)(message + 8U + sizeof(*ip));
        udp->source = client->sin_port;
        udp->dest = htons(config->listen_port);
        udp->len = htons((uint16_t)(sizeof(*udp) + quoted_len));
        uint16_t checksum = htons(bpf2socks_udp_checksum_fold(bpf2socks_udp_checksum_add_bytes(0, message, sizeof(message))));
        memcpy(message + 2U, &checksum, sizeof(checksum));
        (void)sendto(state->token_notice4_fd, message, sizeof(message), 0,
            (const struct sockaddr *)client, sizeof(*client));
        return;
    }

    if (state->token_notice6_fd < 0) {
        state->token_notice6_fd = socket(AF_INET6, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_ICMPV6);
        if (state->token_notice6_fd < 0) return;
    }
    struct sockaddr_in6 client = *(const struct sockaddr_in6 *)&packet->client_addr;
    uint8_t message[8U + sizeof(struct ipv6hdr) + sizeof(struct bpf2socks_udp_header)];
    memset(message, 0, sizeof(message));
    message[0] = 1U; /* destination unreachable; the kernel fills the checksum */
    message[1] = 4U; /* port unreachable */
    struct ipv6hdr *ip = (struct ipv6hdr *)(message + 8U);
    ip->version = 6;
    ip->payload_len = htons((uint16_t)(sizeof(struct bpf2socks_udp_header) + quoted_len));
    ip->nexthdr = IPPROTO_UDP;
    ip->hop_limit = 64;
    memcpy(&ip->saddr, &client.sin6_addr, 16U);
    memcpy(&ip->daddr, packet->token_addr, 16U);
    struct bpf2socks_udp_header *udp = (struct bpf2socks_udp_header *)(message + 8U + sizeof(*ip));
    udp->source = client.sin6_port;
    udp->dest = htons(config->listen_port);
    udp->len = htons((uint16_t)(sizeof(*udp) + quoted_len));
    client.sin6_port = 0;
    (void)sendto(state->token_notice6_fd, message, sizeof(message), 0,
        (const struct sockaddr *)&client, sizeof(client));
}

/* The shared LRU can reuse a key even between a lookup and a delete.
 * Evict only this client's cached copies and let the map reclaim its keys. */
void bpf2socks_udp_token_forget_client(struct bpf2socks_udp_state *state, uint16_t listen_port,
    const struct bpf2socks_udp_client_session *session) {
    if (!state->token_cache) return;
    for (const struct bpf2socks_udp_reply_binding *b = session->bindings; b; b = b->next) {
        if (!bpf2socks_udp_binding_has_token(b)) continue;
        struct bpf2socks_token_key key;
        fill_udp_token_key(&key, &session->client_addr, session->client_addr.ss_family, b->token_addr, listen_port);
        struct bpf2socks_udp_token_cache_entry *entry = udp_token_cache_slot(state, &key);
        if (entry && memcmp(&entry->key, &key, sizeof(key)) == 0) entry->expires_ms = 0;
    }
}

int bpf2socks_udp_token_parse_cmsgs(
    struct msghdr *msg,
    struct bpf2socks_udp_client_packet *packet) {
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(msg); cmsg != NULL; cmsg = CMSG_NXTHDR(msg, cmsg)) {
        if (cmsg->cmsg_level == IPPROTO_IP && cmsg->cmsg_type == IP_PKTINFO &&
            cmsg->cmsg_len >= CMSG_LEN(sizeof(struct in_pktinfo))) {
            const struct in_pktinfo *pktinfo = (const struct in_pktinfo *)CMSG_DATA(cmsg);
            packet->token_family = AF_INET;
            memcpy(packet->token_addr, &pktinfo->ipi_addr, 4U);
            return 0;
        }
        if (cmsg->cmsg_level == IPPROTO_IPV6 && cmsg->cmsg_type == IPV6_PKTINFO &&
            cmsg->cmsg_len >= CMSG_LEN(sizeof(struct in6_pktinfo))) {
            const struct in6_pktinfo *pktinfo = (const struct in6_pktinfo *)CMSG_DATA(cmsg);
            packet->token_family = AF_INET6;
            memcpy(packet->token_addr, &pktinfo->ipi6_addr, 16U);
            return 0;
        }
    }
    errno = ENOMSG;
    return -1;
}
