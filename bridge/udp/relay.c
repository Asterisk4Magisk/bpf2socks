// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "bridge/udp/relay.h"
#include "bridge/internal.h"
#include "bridge/protocol/datagram.h"
#include "bridge/udp/associate.h"
#include "bridge/udp/dns/relay.h"
#include "bridge/udp/dns/table.h"
#include "bridge/udp/packet.h"
#include "bridge/udp/reply/binding.h"
#include "bridge/udp/reply/downlink.h"
#include "bridge/udp/reply/queue.h"
#include "bridge/udp/reply/socket.h"
#include "bridge/udp/session.h"
#include "bridge/udp/state.h"
#include "bridge/udp/token.h"
#include "core/log.h"
#include "core/token.h"
#include "core/util.h"
#include "fastpath/udp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static bool resolve_client_packet(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_client_packet *packet,
    uint64_t now_ms,
    struct bpf2socks_udp_client_session **matched) {
    struct bpf2socks_udp_client_session *session = bpf2socks_udp_session_find(state, packet, NULL);
    if (bpf2socks_udp_token_lookup_original(state, worker, packet, session, now_ms) < 0) return false;
    /* Two owners can reuse a source port. Each relay carries one owner's replies. */
    while (session != NULL && session->owner_uid != packet->owner_uid) {
        session = bpf2socks_udp_session_find(state, packet, session);
    }
    *matched = session;
    return true;
}

/* Counts a relay datagram that recvmmsg could not decode; true means skip it. */
bool bpf2socks_udp_relay_skip_unusable(
    struct bpf2socks_bridge_worker *worker,
    const struct bpf2socks_udp_rx_msg *message) {
    if (message->error == 0) return false;
    if (message->error == EMSGSIZE) {
        ++worker->udp_stats.udp_drops_oversized;
    } else {
        ++worker->udp_stats.udp_drops_malformed_socks5;
    }
    return true;
}

static void flush_udp_outgoing(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_client_session **sessions,
    const struct bpf2socks_udp_tx_msg *messages,
    unsigned int count) {
    for (unsigned int i = 0U; i < count; ++i) {
        struct bpf2socks_udp_client_session *session = sessions[i];
        if (session == NULL) continue;
        struct bpf2socks_udp_tx_msg batch[BPF2SOCKS_UDP_MAX_BATCH];
        unsigned int batch_count = 0U;
        for (unsigned int j = i; j < count; ++j) {
            if (sessions[j] != session) continue;
            batch[batch_count++] = messages[j];
            sessions[j] = NULL;
        }
        if (bpf2socks_udp_relay_send_batch(worker, session, batch, batch_count) < 0) {
            ++worker->udp_stats.udp_send_errors;
            BPF2SOCKS_LOG_THROTTLED("SOCKS5 UDP send failed: errno=%d", errno);
            bpf2socks_udp_session_drop(state, session);
        }
    }
}

void bpf2socks_udp_handle_client_packets(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    int listener_fd,
    struct mmsghdr *vec,
    size_t control_size) {
    uint32_t batch = state->batch_size;
    size_t payload_stride = BPF2SOCKS_UDP_BUFFER_SIZE;
    int received = recvmmsg(listener_fd, vec, batch, MSG_DONTWAIT, NULL);
    if (received < 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            BPF2SOCKS_LOG_THROTTLED("failed to receive UDP client packet batch: errno=%d", errno);
        }
        return;
    }

    struct bpf2socks_udp_client_session *outgoing_sessions[batch];
    struct bpf2socks_udp_tx_msg outgoing_messages[batch];
    unsigned int outgoing_count = 0U;
    struct bpf2socks_dns_transaction *dns_transactions[batch];
    struct bpf2socks_udp_tx_msg dns_messages[batch];
    unsigned int dns_count = 0U;
    /* Only the first outgoing_count/dns_count entries are ever read. */
    uint64_t now_ms = bpf2socks_now_ms();
    bool dns_checked = false;
    bool dns_ready[BPF2SOCKS_DNS_CHANNELS_PER_WORKER] = {false};

    for (int i = 0; i < received; ++i) {
        struct bpf2socks_udp_client_packet packet;
        memset(&packet, 0, sizeof(packet));
        if ((vec[i].msg_hdr.msg_flags & MSG_TRUNC) != 0 || vec[i].msg_len > payload_stride) {
            ++worker->udp_stats.udp_drops_oversized;
            BPF2SOCKS_LOG_THROTTLED("dropping truncated UDP client packet: len=%u flags=0x%x",
                vec[i].msg_len,
                vec[i].msg_hdr.msg_flags);
            continue;
        }
        packet.client_addr = *(struct sockaddr_storage *)vec[i].msg_hdr.msg_name;
        packet.client_addr_len = vec[i].msg_hdr.msg_namelen;
        packet.payload = vec[i].msg_hdr.msg_iov->iov_base;
        packet.payload_len = vec[i].msg_len;
        ++worker->udp_stats.udp_packets_from_client;

        struct bpf2socks_udp_client_session *existing_session = NULL;
        int parse_result = bpf2socks_udp_token_parse_cmsgs(&vec[i].msg_hdr, &packet);
        if (parse_result < 0 || !resolve_client_packet(state, worker, &packet, now_ms, &existing_session)) {
            ++worker->udp_stats.udp_token_misses;
            BPF2SOCKS_LOG_THROTTLED("missing UDP original destination: errno=%d", errno);
            if (parse_result == 0) bpf2socks_udp_token_notify_unknown(state, worker->config, &packet, now_ms);
            continue;
        }
        if (existing_session != NULL) {
            existing_session->token_lookup_mode = packet.token_lookup_mode;
        }

        if (bpf2socks_udp_dns_is_candidate(worker->config, &packet)) {
            struct bpf2socks_dns_packet_info dns_info;
            if (bpf2socks_dns_parse_query(packet.payload, packet.payload_len, &dns_info) == 0) {
                if (!dns_checked) {
                    bpf2socks_udp_dns_expire_transactions(state, worker, now_ms);
                    dns_checked = true;
                }
                if (bpf2socks_udp_dns_prepare_query(
                        state,
                        worker,
                        &packet,
                        &dns_info,
                        now_ms,
                        dns_ready,
                        &dns_transactions[dns_count],
                        &dns_messages[dns_count]) == 0) {
                    ++dns_count;
                    continue;
                }
                // DNS channel not ready (handshaking); fall through to
                // regular UDP session path instead of dropping the query.
            }
        }

        /* Send borrowed session pointers before an allocation can evict them. */
        if (!existing_session && outgoing_count && !state->free_sessions &&
            state->sessions_initialized == state->session_cap) {
            flush_udp_outgoing(state, worker, outgoing_sessions, outgoing_messages, outgoing_count);
            outgoing_count = 0U;
        }
        struct bpf2socks_udp_client_session *session = bpf2socks_udp_session_get(state, &packet, worker, existing_session);
        if (session == NULL) {
            BPF2SOCKS_LOG_THROTTLED("SOCKS5 UDP ASSOCIATE failed: errno=%d", errno);
            continue;
        }
        struct bpf2socks_udp_reply_binding *binding = bpf2socks_udp_binding_find(
            state, session, &packet.original_dst, worker);
        if (binding == NULL) {
            binding = bpf2socks_udp_binding_create_for_packet(state, session, &packet, worker);
            if (binding == NULL) continue;
        } else {
            ++worker->udp_stats.udp_reply_binding_hits;
            bool needs_original_reply_socket = bpf2socks_udp_packet_needs_original_reply_socket(&packet);
            if (!needs_original_reply_socket && binding->reply_fd >= 0) {
                bpf2socks_udp_binding_close_reply(binding);
            } else if (needs_original_reply_socket && binding->reply_fd < 0) {
                bool reply_raw = false;
                int reply_fd = bpf2socks_udp_reply_socket_create(&binding->original_dst, &reply_raw);
                if (reply_fd < 0) {
                    BPF2SOCKS_LOG_THROTTLED("failed to create UDP original reply socket: errno=%d", errno);
                    continue;
                }
                bpf2socks_udp_binding_set_reply(binding, reply_fd, reply_raw);
            }
            memcpy(binding->token_addr, packet.token_addr, packet.token_family == AF_INET6 ? 16U : 4U);
            bpf2socks_udp_binding_set_connected(binding, packet.connected_udp_token);
            binding->last_seen_ms = now_ms;
            bpf2socks_udp_binding_lru_touch(state, binding);
        }

        if (session->stage != BPF2SOCKS_UDP_SESSION_READY) {
            if (bpf2socks_udp_session_queue_pending(
                    state,
                    session,
                    &packet.original_dst,
                    packet.payload,
                    packet.payload_len,
                    payload_stride) < 0) {
                if (errno == ENOBUFS) {
                    ++worker->udp_stats.udp_drops_pending_budget;
                    BPF2SOCKS_LOG_THROTTLED("dropping UDP pending packet: pending budget exhausted");
                } else {
                    ++worker->udp_stats.udp_send_errors;
                }
            }
            continue;
        }

        outgoing_sessions[outgoing_count] = session;
        outgoing_messages[outgoing_count] = (struct bpf2socks_udp_tx_msg){
            .addr = packet.original_dst,
            .payload = packet.payload,
            .payload_len = packet.payload_len,
        };
        ++outgoing_count;
    }

    /* recvmmsg overwrites both capacities for the slots it filled. */
    for (int i = 0; i < received; ++i) {
        vec[i].msg_hdr.msg_namelen = sizeof(struct sockaddr_storage);
        vec[i].msg_hdr.msg_controllen = control_size;
    }
    bpf2socks_udp_dns_flush_outgoing(state, worker, dns_transactions, dns_messages, dns_count);

    flush_udp_outgoing(state, worker, outgoing_sessions, outgoing_messages, outgoing_count);
}

int bpf2socks_udp_receive_error(struct bpf2socks_bridge_worker *worker, int error) {
    if (error == EMSGSIZE) {
        ++worker->udp_stats.udp_drops_oversized;
        return 0;
    }
    return error == EAGAIN || error == EWOULDBLOCK ? 0 : -1;
}

void bpf2socks_udp_handle_upstream_packets(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_client_session *session,
    struct mmsghdr *upstream) {
    uint32_t batch = state->batch_size;
    size_t slot_bytes = bpf2socks_udp_downlink_slot_size(session->gro);
    if (bpf2socks_udp_downlink_reserve_slots(state, &batch, slot_bytes) < 0) {
        bpf2socks_udp_downlink_set_waiting(state, session, true);
        if (bpf2socks_udp_downlink_set_paused(state, session, true) < 0) {
            ++worker->udp_stats.udp_send_errors;
            bpf2socks_udp_session_drop(state, session);
        }
        return;
    }
    int result;
    if (session->gro) {
        result = bpf2socks_gro_receive(state, worker, session, batch);
    } else {
        struct bpf2socks_udp_rx_msg messages[batch];
        result = bpf2socks_bridge_udp_recvmmsg(session->udp_fd, messages, batch, upstream,
            worker->config->flow_metadata_token);
        if (result < 0) result = bpf2socks_udp_receive_error(worker, errno);
        else if (result > 0) result = bpf2socks_udp_forward_replies(state, worker, session, messages, result);
    }
    bpf2socks_udp_downlink_release_reservation(state);
    if (result < 0) bpf2socks_udp_session_drop(state, session);
}

/* All receive backends hold a downlink reservation and borrow packet storage
 * until this function returns. Queued retries own their own copies. */
int bpf2socks_udp_forward_replies(struct bpf2socks_udp_state *state, struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_client_session *session, struct bpf2socks_udp_rx_msg *messages, int received) {
    struct bpf2socks_udp_downlink_batch downlink_batch;
    bpf2socks_udp_downlink_batch_init(&downlink_batch);

    for (int i = 0; i < received; ++i) {
        ++worker->udp_stats.udp_packets_from_upstream;
        if (bpf2socks_udp_relay_skip_unusable(worker, &messages[i])) continue;
        if (messages[i].addr.family == AF_UNSPEC) {
            struct bpf2socks_udp_reply_binding *domain_binding =
                bpf2socks_udp_binding_find_by_domain_port(session, messages[i].addr.port);
            if (domain_binding == NULL) {
                ++worker->udp_stats.udp_drops_malformed_socks5;
                continue;
            }
            messages[i].addr = domain_binding->original_dst;
        }
        struct bpf2socks_udp_reply_binding *binding = bpf2socks_udp_binding_find(
            state, session, &messages[i].addr, worker);
        if (binding == NULL) {
            // The batch borrows bindings. Flush before eviction can recycle
            // a source address or fd. Queued retries already pin their bindings.
            if (state->binding_count >= state->binding_cap && downlink_batch.count &&
                bpf2socks_udp_downlink_batch_flush(state, &downlink_batch, worker) < 0)
                goto batch_failed;
            binding = bpf2socks_udp_binding_create_fullcone(state, session, &messages[i].addr, worker);
            if (binding == NULL) {
                ++worker->udp_stats.udp_drops_malformed_socks5;
                continue;
            }
        } else {
            ++worker->udp_stats.udp_reply_binding_hits;
        }
        if (binding->reply_raw && binding->reply_fd >= 0) {
            if (bpf2socks_udp_downlink_batch_flush(state, &downlink_batch, worker) < 0)
                goto batch_failed;
            if (bpf2socks_udp_downlink_find_channel(session, binding, binding->reply_fd, false, true) != NULL) {
                if (bpf2socks_udp_downlink_queue_packet(
                        state,
                        session,
                        binding,
                        &messages[i],
                        binding->reply_fd,
                        false,
                        true) < 0) {
                    ++worker->udp_stats.udp_send_errors;
                    BPF2SOCKS_LOG_THROTTLED("failed to queue UDP raw response to client: errno=%d", errno);
                    return -1;
                }
                continue;
            }
            int send_result = binding->original_dst.family == AF_INET6
                ? bpf2socks_udp_raw_send6(
                      binding->reply_fd,
                      session,
                      binding,
                      messages[i].payload,
                      messages[i].payload_len)
                : bpf2socks_udp_raw_send4(
                      binding->reply_fd,
                      session,
                      binding,
                      messages[i].payload,
                      messages[i].payload_len);
            if (send_result < 0) {
                enum bpf2socks_udp_downlink_send_result result =
                    bpf2socks_udp_downlink_classify_send_result(-1, 1U, errno);
                /* A header-included raw send is never fragmented: drop only
                 * the datagram larger than the route MTU, not the session. */
                if (result == BPF2SOCKS_UDP_DOWNLINK_SEND_OVERSIZED) {
                    ++worker->udp_stats.udp_drops_oversized;
                    BPF2SOCKS_LOG_THROTTLED("dropping UDP response larger than the client route MTU: len=%zu",
                        messages[i].payload_len);
                    continue;
                }
                if (result == BPF2SOCKS_UDP_DOWNLINK_SEND_RETRY) {
                    if (bpf2socks_udp_downlink_queue_packet(
                            state,
                            session,
                            binding,
                            &messages[i],
                            binding->reply_fd,
                            false,
                            true) == 0) {
                        continue;
                    }
                }
                ++worker->udp_stats.udp_send_errors;
                BPF2SOCKS_LOG_THROTTLED("failed to send UDP response to client: errno=%d", errno);
                return -1;
            }
            uint64_t now_ms = bpf2socks_now_ms();
            session->last_seen_ms = now_ms;
            binding->last_seen_ms = now_ms;
            bpf2socks_udp_binding_lru_touch(state, binding);
            bpf2socks_udp_lru_touch(state, session);
            ++worker->udp_stats.udp_packets_to_client;
            ++worker->udp_stats.udp_copy_sends;
            continue;
        }

        bool use_pktinfo = binding->reply_fd < 0;
        int fd = binding->reply_fd;
        if (use_pktinfo) {
            fd = session->client_addr.ss_family == AF_INET6 && worker->udp6_listener_fd >= 0
                ? worker->udp6_listener_fd : worker->udp4_listener_fd;
        }
        if (bpf2socks_udp_downlink_batch_queue(state, &downlink_batch, worker,
                session, binding, &messages[i], fd, use_pktinfo) < 0) goto batch_failed;
    }

    if (bpf2socks_udp_downlink_batch_flush(state, &downlink_batch, worker) == 0) return 0;

batch_failed:
    ++worker->udp_stats.udp_send_errors;
    BPF2SOCKS_LOG_THROTTLED("failed to send UDP response batch to client: errno=%d", errno);
    return -1;
}
