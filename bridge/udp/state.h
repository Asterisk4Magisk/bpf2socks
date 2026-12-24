// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BRIDGE_UDP_STATE_H
#define BPF2SOCKS_BRIDGE_UDP_STATE_H

#include "bridge/udp/dns/channel.h"
#include "bridge/udp/dns/table.h"
#include "bridge/udp/events.h"
#include "bridge/udp/reply/index.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/epoll.h>

struct bpf2socks_fastpath;
struct bpf2socks_udp_budget;
struct bpf2socks_udp_client_session;
struct bpf2socks_udp_downlink_channel;
struct bpf2socks_udp_relay_registry;
struct bpf2socks_udp_reply_binding;
struct bpf2socks_udp_token_cache_entry;
struct bpf2socks_uring;

/* State shared by the UDP worker's modules; each worker thread owns one bpf2socks_udp_state. */

struct bpf2socks_udp_state {
    const struct bpf2socks_fastpath *fastpath;
    struct bpf2socks_uring *uring;
    struct mmsghdr *gro_slots;
    struct bpf2socks_udp_token_cache_entry *token_cache;
    struct bpf2socks_udp_client_session *sessions;
    struct bpf2socks_udp_client_session *free_sessions;
    struct bpf2socks_udp_reply_binding *bindings;
    struct bpf2socks_udp_reply_binding *free_bindings;
    struct bpf2socks_udp_session_fd_refs *session_refs;
    struct epoll_event *events;
    uint64_t *event_generations;
    uint64_t next_event_generation;
    struct bpf2socks_udp_client_session **session_buckets;
    struct bpf2socks_udp_client_session *lru_head;
    struct bpf2socks_udp_client_session *lru_tail;
    struct bpf2socks_udp_client_session *handshake_head;
    struct bpf2socks_udp_client_session *handshake_tail;
    struct bpf2socks_udp_reply_binding *binding_lru_head;
    struct bpf2socks_udp_reply_binding *binding_lru_tail;
    struct bpf2socks_udp_binding_index binding_index;
    struct bpf2socks_udp_downlink_channel *retired_downlink_channels;
    struct bpf2socks_udp_downlink_channel *downlink_retries;
    struct bpf2socks_udp_downlink_channel *downlink_oldest;
    struct bpf2socks_udp_downlink_channel *downlink_newest;
    struct bpf2socks_udp_fd_ref listener4_ref;
    struct bpf2socks_udp_fd_ref listener6_ref;
    struct bpf2socks_udp_fd_ref budget_wake_ref;
    struct bpf2socks_udp_fd_ref destroy_events_ref;
    struct bpf2socks_udp_dns_channel dns_channels[BPF2SOCKS_DNS_CHANNELS_PER_WORKER];
    struct bpf2socks_dns_table dns_table;
    int dns_raw4_fd;
    int dns_raw6_fd;
    /* Raw ICMP sockets that tell a local client its token is unknown. */
    int token_notice4_fd;
    int token_notice6_fd;
    uint64_t token_notice_window_ms;
    uint32_t token_notice_count;
    int epoll_fd;
    /* Earliest session/binding/DNS deadline found by the last maintenance pass. */
    uint64_t next_deadline_ms;
    /* Slots below these cursors have been used at least once. Recycle them first. */
    size_t sessions_initialized;
    size_t bindings_initialized;
    size_t session_cap;
    size_t binding_cap;
    size_t binding_count;
    struct bpf2socks_udp_budget *pending_budget;
    size_t downlink_read_reservation;
    size_t plain_waiters;
    size_t gro_waiters;
    uint32_t worker_id;
    size_t event_cap;
    uint32_t next_dns_channel;
    struct bpf2socks_udp_relay_registry *relay_registry;
    /* Kernel notifications of destroyed UDP sockets (sock_diag multicast). */
    int destroy_events_fd;
    int release_error;
    /* Ports whose local clients may be gone, consumed by release_flagged_sessions. */
    uint8_t *released_ports;
    /* Earliest release_retry_ms of any session; NO_DEADLINE when none. */
    uint64_t release_retry_due_ms;
    /* Per port: low 32 bits of the time its last destroy notification was handled (0: never). */
    uint32_t *port_destroyed_ms;
    /* Until then every new local session is checked: notifications were lost. */
    uint64_t check_new_sessions_until_ms;
    /*
     * Every UDP close in the system is notified; with no local session to
     * release the worker stops watching, so other apps' sockets cannot wake it.
     */
    size_t local_session_count;
    bool destroy_events_armed;
    /* Datagrams moved per recvmmsg/sendmmsg call. */
    uint32_t batch_size;
    uint64_t idle_timeout_ms;
};

#endif
