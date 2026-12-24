// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "bridge/udp/dns/relay.h"
#include "bridge/internal.h"
#include "bridge/protocol/datagram.h"
#include "bridge/udp/associate.h"
#include "bridge/udp/dns/channel.h"
#include "bridge/udp/dns/table.h"
#include "bridge/udp/packet.h"
#include "bridge/udp/relay.h"
#include "bridge/udp/reply/binding.h"
#include "bridge/udp/reply/downlink.h"
#include "bridge/udp/reply/socket.h"
#include "bridge/udp/session.h"
#include "bridge/udp/state.h"
#include "core/log.h"
#include "core/util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

bool bpf2socks_udp_dns_is_candidate(
    const struct bpf2socks_runtime_config *config,
    const struct bpf2socks_udp_client_packet *packet) {
    return config != NULL &&
        config->policy.enable_dns_hijack &&
        packet != NULL &&
        packet->original_dst.port == 53U &&
        (packet->original_dst.family == AF_INET || packet->original_dst.family == AF_INET6);
}

void bpf2socks_udp_dns_expire_transactions(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    uint64_t now_ms) {
    if (state == NULL || worker == NULL || worker->config == NULL) return;
    bool stale_channels[BPF2SOCKS_DNS_CHANNELS_PER_WORKER] = {false};
    size_t expired = bpf2socks_dns_table_expire(
        &state->dns_table,
        now_ms,
        worker->config->dns_transaction_timeout_milliseconds,
        BPF2SOCKS_DNS_MAX_EXPIRE_PER_LOOP,
        stale_channels,
        BPF2SOCKS_DNS_CHANNELS_PER_WORKER);
    worker->udp_stats.dns_transaction_timeouts += (uint64_t)expired;
    for (uint32_t i = 0U; i < BPF2SOCKS_DNS_CHANNELS_PER_WORKER; ++i) {
        if (!stale_channels[i]) continue;
        ++worker->udp_stats.dns_channel_timeout_rebuilds;
        bpf2socks_udp_dns_close_channel(state, &state->dns_channels[i], now_ms);
    }
}

int bpf2socks_udp_dns_prepare_query(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_client_packet *packet,
    const struct bpf2socks_dns_packet_info *info,
    uint64_t now_ms,
    bool *batch_ready,
    struct bpf2socks_dns_transaction **out_tx,
    struct bpf2socks_udp_tx_msg *out_message) {
    if (state == NULL || worker == NULL || packet == NULL || info == NULL ||
        out_tx == NULL || out_message == NULL) {
        errno = EINVAL;
        return -1;
    }
    struct bpf2socks_udp_dns_channel *channel = bpf2socks_udp_dns_select_channel(state, worker, now_ms, batch_ready);
    if (channel == NULL) return -1;

    bool allocate_from_free_stack = state->dns_table.free_count > 0U;
    struct bpf2socks_dns_transaction *tx = bpf2socks_dns_table_alloc(
        &state->dns_table,
        channel->index,
        info->id,
        info->question_fingerprint,
        now_ms);
    if (tx == NULL) return -1;
    if (allocate_from_free_stack) {
        ++worker->udp_stats.dns_free_stack_allocations;
    } else {
        ++worker->udp_stats.dns_full_table_evictions;
    }

    tx->client_addr = packet->client_addr;
    tx->client_addr_len = packet->client_addr_len;
    tx->original_dst = packet->original_dst;
    tx->token_family = packet->token_family;
    memcpy(tx->token_addr, packet->token_addr, packet->token_family == AF_INET6 ? 16U : 4U);
    tx->connected_udp_token = packet->connected_udp_token;

    bpf2socks_dns_set_id(packet->payload, packet->payload_len, tx->rewritten_id);
    *out_tx = tx;
    *out_message = (struct bpf2socks_udp_tx_msg){
        .addr = packet->original_dst,
        .source = packet->client_addr,
        .owner_uid = packet->owner_uid,
        .payload = packet->payload,
        .payload_len = packet->payload_len,
    };
    return 0;
}

void bpf2socks_udp_dns_flush_outgoing(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_dns_transaction **transactions,
    struct bpf2socks_udp_tx_msg *messages,
    unsigned int count) {
    if (state == NULL || worker == NULL || transactions == NULL || messages == NULL) {
        return;
    }
    for (unsigned int i = 0U; i < count; ++i) {
        if (transactions[i] == NULL) continue;
        uint32_t channel_index = transactions[i]->channel_index;
        if (channel_index >= BPF2SOCKS_DNS_CHANNELS_PER_WORKER) {
            bpf2socks_dns_table_release(&state->dns_table, transactions[i]);
            transactions[i] = NULL;
            continue;
        }
        struct bpf2socks_udp_dns_channel *channel = &state->dns_channels[channel_index];
        struct bpf2socks_udp_tx_msg send_messages[BPF2SOCKS_UDP_MAX_BATCH];
        struct bpf2socks_dns_transaction *send_transactions[BPF2SOCKS_UDP_MAX_BATCH];
        unsigned int send_count = 0U;
        for (unsigned int j = i; j < count; ++j) {
            if (transactions[j] == NULL || transactions[j]->channel_index != channel_index) continue;
            send_transactions[send_count] = transactions[j];
            send_messages[send_count++] = messages[j];
            transactions[j] = NULL;
        }
        if (!channel->available || channel->udp_fd < 0) {
            bpf2socks_udp_dns_close_channel(state, channel, bpf2socks_now_ms());
            continue;
        }
        int sent = bpf2socks_bridge_udp_sendmmsg(bpf2socks_plain_send, channel->udp_fd,
            bpf2socks_udp_relay_destination(&channel->relay_addr, channel->relay_connected),
            channel->relay_addr_len, send_messages, send_count,
            worker->config->flow_metadata_token);
        if (sent <= 0) {
            ++worker->udp_stats.udp_send_errors;
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) {
                for (unsigned int j = 0U; j < send_count; ++j) {
                    bpf2socks_dns_table_release(&state->dns_table, send_transactions[j]);
                }
            } else {
                bpf2socks_udp_dns_close_channel(state, channel, bpf2socks_now_ms());
            }
            continue;
        }
        worker->udp_stats.udp_packets_to_upstream += (uint64_t)sent;
        worker->udp_stats.udp_copy_sends += (uint64_t)sent;
        if ((unsigned int)sent < send_count) {
            ++worker->udp_stats.udp_send_errors;
            for (unsigned int j = (unsigned int)sent; j < send_count; ++j) {
                bpf2socks_dns_table_release(&state->dns_table, send_transactions[j]);
            }
        }
    }
}

static int ensure_dns_raw_reply_socket(struct bpf2socks_udp_state *state, int family) {
    if (state == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (family == AF_INET) {
        if (state->dns_raw4_fd < 0) state->dns_raw4_fd = bpf2socks_udp_raw_reply_socket_create4();
        return state->dns_raw4_fd;
    }
    if (family == AF_INET6) {
        if (state->dns_raw6_fd < 0) state->dns_raw6_fd = bpf2socks_udp_raw_reply_socket_create6();
        return state->dns_raw6_fd;
    }
    errno = EAFNOSUPPORT;
    return -1;
}

static int send_dns_response_with_binding(
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_client_session *session,
    struct bpf2socks_udp_reply_binding *binding,
    const struct bpf2socks_udp_rx_msg *message) {
    if (worker == NULL || session == NULL || binding == NULL || message == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (binding->reply_fd >= 0) {
        if (binding->reply_raw) {
            int send_result = binding->original_dst.family == AF_INET6
                ? bpf2socks_udp_raw_send6(binding->reply_fd, session, binding, message->payload, message->payload_len)
                : bpf2socks_udp_raw_send4(binding->reply_fd, session, binding, message->payload, message->payload_len);
            if (send_result < 0) return -1;
            ++worker->udp_stats.udp_packets_to_client;
            ++worker->udp_stats.udp_copy_sends;
            return 0;
        }
        struct bpf2socks_udp_downlink_batch batch;
        bpf2socks_udp_downlink_batch_init(&batch);
        if (bpf2socks_udp_downlink_batch_queue(NULL, &batch, worker, session, binding, message, binding->reply_fd, false) < 0) {
            return -1;
        }
        return bpf2socks_udp_downlink_batch_flush(NULL, &batch, worker);
    }

    int reply_listener_fd = session->client_addr.ss_family == AF_INET6 && worker->udp6_listener_fd >= 0
        ? worker->udp6_listener_fd
        : worker->udp4_listener_fd;
    struct bpf2socks_udp_downlink_batch batch;
    bpf2socks_udp_downlink_batch_init(&batch);
    if (bpf2socks_udp_downlink_batch_queue(NULL, &batch, worker, session, binding, message, reply_listener_fd, true) < 0) {
        return -1;
    }
    return bpf2socks_udp_downlink_batch_flush(NULL, &batch, worker);
}

static int send_dns_response_to_client(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_dns_transaction *tx,
    const struct bpf2socks_udp_rx_msg *message) {
    if (state == NULL || worker == NULL || tx == NULL || message == NULL) {
        errno = EINVAL;
        return -1;
    }
    struct bpf2socks_udp_client_session session;
    memset(&session, 0, sizeof(session));
    session.used = true;
    session.client_addr = tx->client_addr;
    session.client_addr_len = tx->client_addr_len;
    session.tcp_fd = -1;
    session.udp_fd = -1;

    struct bpf2socks_udp_reply_binding binding;
    memset(&binding, 0, sizeof(binding));
    binding.used = true;
    binding.original_dst = tx->original_dst;
    binding.connected_udp_token = tx->connected_udp_token;
    binding.reply_fd = -1;
    binding.reply_raw = false;
    binding.owner = &session;
    memcpy(binding.token_addr, tx->token_addr, tx->token_family == AF_INET6 ? 16U : 4U);

    if (!tx->connected_udp_token) {
        int raw_fd = ensure_dns_raw_reply_socket(state, tx->original_dst.family);
        if (raw_fd >= 0) {
            binding.reply_fd = raw_fd;
            binding.reply_raw = true;
            int result = send_dns_response_with_binding(worker, &session, &binding, message);
            /* The kernel never fragments a header-included raw send, so a
             * response larger than the route MTU (a hotspot client behind a
             * 1500 B link) needs a UDP socket that the kernel may fragment. */
            if (result == 0 || errno != EMSGSIZE) return result;
        }

        bool reply_raw = false;
        int reply_fd = bpf2socks_udp_reply_socket_create(&tx->original_dst, &reply_raw);
        if (reply_fd < 0) return -1;
        binding.reply_fd = reply_fd;
        binding.reply_raw = reply_raw;
        int result = send_dns_response_with_binding(worker, &session, &binding, message);
        close(reply_fd);
        return result;
    }

    return send_dns_response_with_binding(worker, &session, &binding, message);
}

void bpf2socks_udp_dns_handle_upstream(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_dns_channel *channel,
    struct mmsghdr *upstream) {
    if (state == NULL || worker == NULL || channel == NULL || upstream == NULL ||
        !channel->available || channel->udp_fd < 0) {
        return;
    }
    uint32_t batch = state->batch_size;
    /* DNS replies use a temporary binding and never enter the session queue. */
    struct bpf2socks_udp_rx_msg messages[batch];
    int received = bpf2socks_bridge_udp_recvmmsg(channel->udp_fd, messages, batch, upstream,
        worker->config->flow_metadata_token);
    if (received <= 0) {
        if (received < 0 && errno == EMSGSIZE) {
            ++worker->udp_stats.udp_drops_oversized;
            return;
        }
        if (received < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            bpf2socks_udp_dns_close_channel(state, channel, bpf2socks_now_ms());
        }
        return;
    }

    for (int i = 0; i < received; ++i) {
        ++worker->udp_stats.udp_packets_from_upstream;
        if (bpf2socks_udp_relay_skip_unusable(worker, &messages[i])) continue;
        struct bpf2socks_dns_packet_info info;
        if (bpf2socks_dns_parse_response(messages[i].payload, messages[i].payload_len, &info) < 0) {
            ++worker->udp_stats.udp_drops_malformed_socks5;
            continue;
        }
        struct bpf2socks_dns_transaction *tx =
            bpf2socks_dns_table_find(&state->dns_table, channel->index, info.id);
        if (tx == NULL) continue;
        if (info.has_question && info.question_fingerprint != tx->question_fingerprint) continue;
        bpf2socks_dns_table_note_response(&state->dns_table, channel->index);
        ++worker->udp_stats.dns_valid_responses;

        bpf2socks_dns_set_id(messages[i].payload, messages[i].payload_len, tx->original_id);
        if (send_dns_response_to_client(state, worker, tx, &messages[i]) < 0) {
            ++worker->udp_stats.udp_send_errors;
            BPF2SOCKS_LOG_THROTTLED("failed to send DNS response to client: errno=%d", errno);
            bpf2socks_dns_table_release(&state->dns_table, tx);
            continue;
        }
        bpf2socks_dns_table_release(&state->dns_table, tx);
    }
}
