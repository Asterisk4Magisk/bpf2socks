// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "bridge/udp/dns/channel.h"
#include "bridge/internal.h"
#include "bridge/protocol/socks5.h"
#include "bridge/udp/associate.h"
#include "bridge/udp/dns/table.h"
#include "bridge/udp/events.h"
#include "bridge/udp/relay_registry.h"
#include "bridge/udp/state.h"
#include "core/socket_util.h"
#include "core/util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

static void reset_dns_channel_fds(struct bpf2socks_udp_state *state, struct bpf2socks_udp_dns_channel *channel) {
    if (channel == NULL) return;
    if (channel->relay_port_claimed) {
        bpf2socks_udp_relay_port_release(state->relay_registry, channel->relay_port);
        channel->relay_port_claimed = false;
    }
    if (channel->tcp_fd >= 0) bpf2socks_udp_epoll_remove(state, channel->tcp_fd);
    if (channel->udp_fd >= 0) bpf2socks_udp_epoll_remove(state, channel->udp_fd);
    if (channel->tcp_fd >= 0) close(channel->tcp_fd);
    if (channel->udp_fd >= 0) close(channel->udp_fd);
    channel->tcp_fd = -1;
    channel->udp_fd = -1;
    channel->available = false;
    channel->stage = BPF2SOCKS_UDP_DNS_IDLE;
    channel->stage_started_ms = 0U;
    channel->write_len = 0U;
    channel->write_offset = 0U;
    channel->read_len = 0U;
    memset(&channel->relay_addr, 0, sizeof(channel->relay_addr));
    channel->relay_addr_len = 0U;
    channel->relay_connected = false;
    memset(&channel->control_ref, 0, sizeof(channel->control_ref));
    channel->control_ref.kind = BPF2SOCKS_UDP_FD_DNS_CONTROL;
    channel->control_ref.fd = -1;
    channel->control_ref.dns_channel_index = channel->index;
    memset(&channel->relay_ref, 0, sizeof(channel->relay_ref));
    channel->relay_ref.kind = BPF2SOCKS_UDP_FD_DNS_RELAY;
    channel->relay_ref.fd = -1;
    channel->relay_ref.dns_channel_index = channel->index;
}

void bpf2socks_udp_dns_close_channel(struct bpf2socks_udp_state *state, struct bpf2socks_udp_dns_channel *channel, uint64_t now_ms) {
    if (state == NULL || channel == NULL) return;
    bpf2socks_dns_table_release_channel(&state->dns_table, channel->index);
    reset_dns_channel_fds(state, channel);
    if (now_ms == 0U) now_ms = bpf2socks_now_ms();
    channel->next_rebuild_ms = now_ms + BPF2SOCKS_DNS_CHANNEL_REBUILD_DELAY_MILLISECONDS;
}

static int advance_dns_channel(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_dns_channel *channel,
    uint32_t events,
    uint64_t now_ms);
void bpf2socks_udp_dns_control_event(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_dns_channel *channel,
    uint32_t events,
    uint64_t now_ms) {
    if (channel == NULL || channel->tcp_fd < 0) return;
    if (channel->stage != BPF2SOCKS_UDP_DNS_IDLE && channel->stage != BPF2SOCKS_UDP_DNS_READY) {
        if (advance_dns_channel(state, worker, channel, events, now_ms) < 0) {
            bpf2socks_udp_dns_close_channel(state, channel, now_ms);
        }
        return;
    }
    if (bpf2socks_udp_control_event_is_failure(channel->tcp_fd, events)) {
        bpf2socks_udp_dns_close_channel(state, channel, now_ms);
    }
}

static int open_dns_channel(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_dns_channel *channel,
    uint64_t now_ms) {
    if (state == NULL || worker == NULL || channel == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (channel->available && channel->udp_fd >= 0) return 0;
    if (channel->stage != BPF2SOCKS_UDP_DNS_IDLE) {
        errno = EAGAIN;
        return -1;
    }
    if (now_ms == 0U) now_ms = bpf2socks_now_ms();
    if (channel->next_rebuild_ms != 0U && now_ms < channel->next_rebuild_ms) {
        errno = EAGAIN;
        return -1;
    }

    reset_dns_channel_fds(state, channel);
    if (worker->config->flow_metadata_token[0]) {
        channel->relay_addr = worker->socks_addr;
        channel->relay_addr_len = worker->socks_addr_len;
        int udp_fd =
            socket(channel->relay_addr.ss_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (udp_fd < 0) return -1;
        bpf2socks_socket_tune_buffers(
            udp_fd, worker->config->udp_socket_buffer_size, worker->config->udp_socket_buffer_size);
        channel->udp_fd = udp_fd;
        channel->relay_connected =
            bpf2socks_udp_relay_connect(udp_fd, &channel->relay_addr, channel->relay_addr_len);
        channel->relay_ref.kind = BPF2SOCKS_UDP_FD_DNS_RELAY;
        channel->relay_ref.fd = udp_fd;
        channel->relay_ref.session = NULL;
        channel->relay_ref.dns_channel_index = channel->index;
        if (bpf2socks_udp_epoll_add(state, udp_fd, &channel->relay_ref) < 0) {
            int saved = errno;
            close(udp_fd);
            channel->udp_fd = -1;
            errno = saved;
            return -1;
        }
        channel->stage = BPF2SOCKS_UDP_DNS_READY;
        channel->available = true;
        channel->next_rebuild_ms = 0U;
        channel->stage_started_ms = 0U;
        ++worker->udp_stats.udp_associate_creates;
        return 0;
    }
    int tcp_fd = bpf2socks_socks5_connect_nonblock(
        (const struct sockaddr *)&worker->socks_addr,
        worker->socks_addr_len);
    if (tcp_fd < 0) {
        int saved = errno;
        channel->next_rebuild_ms = now_ms + BPF2SOCKS_DNS_CHANNEL_REBUILD_DELAY_MILLISECONDS;
        errno = saved;
        return -1;
    }
    channel->tcp_fd = tcp_fd;
    channel->udp_fd = -1;
    channel->stage = BPF2SOCKS_UDP_DNS_CONNECTING;
    channel->stage_started_ms = now_ms;
    channel->control_ref.kind = BPF2SOCKS_UDP_FD_DNS_CONTROL;
    channel->control_ref.fd = tcp_fd;
    channel->control_ref.session = NULL;
    channel->control_ref.dns_channel_index = channel->index;
    if (bpf2socks_udp_epoll_add_events(state, tcp_fd, &channel->control_ref, EPOLLOUT | EPOLLRDHUP) < 0) {
        int saved = errno;
        close(tcp_fd);
        channel->tcp_fd = -1;
        channel->stage = BPF2SOCKS_UDP_DNS_IDLE;
        channel->next_rebuild_ms = now_ms + BPF2SOCKS_DNS_CHANNEL_REBUILD_DELAY_MILLISECONDS;
        errno = saved;
        return -1;
    }
    errno = EAGAIN;
    return -1;
}

static int finish_dns_channel_connect(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_dns_channel *channel,
    uint64_t now_ms) {
    int error = 0;
    socklen_t error_len = sizeof(error);
    if (getsockopt(channel->tcp_fd, SOL_SOCKET, SO_ERROR, &error, &error_len) != 0 || error != 0) {
        if (error != 0) errno = error;
        return -1;
    }
    channel->write_len = bpf2socks_socks5_build_hello(channel->write_buf, sizeof(channel->write_buf));
    if (channel->write_len == 0U) return -1;
    channel->write_offset = 0U;
    channel->read_len = 0U;
    channel->stage = BPF2SOCKS_UDP_DNS_HELLO_WRITE;
    channel->stage_started_ms = now_ms;
    return advance_dns_channel(state, worker, channel, EPOLLOUT, now_ms);
}

static int dns_channel_do_write(struct bpf2socks_udp_dns_channel *channel) {
    while (channel->write_offset < channel->write_len) {
        ssize_t sent = send(
            channel->tcp_fd,
            channel->write_buf + channel->write_offset,
            channel->write_len - channel->write_offset,
            MSG_DONTWAIT | MSG_NOSIGNAL);
        if (sent < 0 && errno == EINTR) continue;
        if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
        if (sent <= 0) return -1;
        channel->write_offset += (size_t)sent;
    }
    return 1;
}

static int dns_channel_do_read(struct bpf2socks_udp_dns_channel *channel, size_t expected) {
    while (channel->read_len < expected) {
        ssize_t received = recv(
            channel->tcp_fd,
            channel->read_buf + channel->read_len,
            expected - channel->read_len,
            MSG_DONTWAIT);
        if (received < 0 && errno == EINTR) continue;
        if (received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
        if (received <= 0) return -1;
        channel->read_len += (size_t)received;
    }
    return 1;
}

static int advance_dns_channel(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_dns_channel *channel,
    uint32_t events,
    uint64_t now_ms) {
    if (channel == NULL || channel->tcp_fd < 0) return -1;

    switch (channel->stage) {
        case BPF2SOCKS_UDP_DNS_CONNECTING:
            if ((events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) != 0U) return -1;
            if ((events & EPOLLOUT) == 0U) return 0;
            if (finish_dns_channel_connect(state, worker, channel, now_ms) < 0) return -1;
            return 0;

        case BPF2SOCKS_UDP_DNS_HELLO_WRITE:
            if ((events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) != 0U) return -1;
            if ((events & EPOLLOUT) == 0U) return 0;
            {
                int result = dns_channel_do_write(channel);
                if (result < 0) return -1;
                if (result == 0) return 0;
            }
            channel->stage = BPF2SOCKS_UDP_DNS_HELLO_READ;
            channel->read_len = 0U;
            channel->stage_started_ms = now_ms;
            if (bpf2socks_udp_epoll_modify(
                    state, channel->tcp_fd, &channel->control_ref, EPOLLIN | EPOLLRDHUP) < 0) return -1;
            return 0;

        case BPF2SOCKS_UDP_DNS_HELLO_READ:
            if ((events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) != 0U) return -1;
            if ((events & EPOLLIN) == 0U) return 0;
            {
                int result = dns_channel_do_read(channel, 2U);
                if (result < 0) return -1;
                if (result == 0) return 0;
                if (bpf2socks_socks5_parse_hello_reply(channel->read_buf, channel->read_len) < 0) return -1;
            }
            channel->write_len = bpf2socks_socks5_build_udp_associate_request(
                channel->write_buf, sizeof(channel->write_buf));
            if (channel->write_len == 0U) return -1;
            channel->write_offset = 0U;
            channel->read_len = 0U;
            channel->stage = BPF2SOCKS_UDP_DNS_ASSOC_WRITE;
            channel->stage_started_ms = now_ms;
            if (bpf2socks_udp_epoll_modify(
                    state, channel->tcp_fd, &channel->control_ref, EPOLLOUT | EPOLLRDHUP) < 0) return -1;
            return 0;

        case BPF2SOCKS_UDP_DNS_ASSOC_WRITE:
            if ((events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) != 0U) return -1;
            if ((events & EPOLLOUT) == 0U) return 0;
            {
                int result = dns_channel_do_write(channel);
                if (result < 0) return -1;
                if (result == 0) return 0;
            }
            channel->stage = BPF2SOCKS_UDP_DNS_ASSOC_READ;
            channel->read_len = 0U;
            channel->stage_started_ms = now_ms;
            if (bpf2socks_udp_epoll_modify(
                    state, channel->tcp_fd, &channel->control_ref, EPOLLIN | EPOLLRDHUP) < 0) return -1;
            return 0;

        case BPF2SOCKS_UDP_DNS_ASSOC_READ:
            if ((events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) != 0U) return -1;
            if ((events & EPOLLIN) == 0U) return 0;
            {
                int result = dns_channel_do_read(channel, 4U);
                if (result < 0) return -1;
                if (result == 0) return 0;
            }
            /* ATYP tells the reply's total length; a domain needs its length byte too. */
            {
                size_t total = bpf2socks_socks5_reply_length(channel->read_buf, channel->read_len);
                if (total == 0U) {
                    int r = dns_channel_do_read(channel, 5U);
                    if (r <= 0) return r;
                    total = bpf2socks_socks5_reply_length(channel->read_buf, channel->read_len);
                }
                if (total == SIZE_MAX || total > sizeof(channel->read_buf)) return -1;
                int r = dns_channel_do_read(channel, total);
                if (r <= 0) return r;
            }
            {
                size_t consumed = 0U;
                int parse_result = bpf2socks_socks5_parse_bound_addr(
                    channel->read_buf, channel->read_len, &consumed,
                    &channel->relay_addr, &channel->relay_addr_len);
                if (parse_result != 0) return -1;
            }
            if (bpf2socks_socks5_replace_unspecified_relay(
                    (const struct sockaddr *)&worker->socks_addr,
                    &channel->relay_addr,
                    &channel->relay_addr_len) < 0) return -1;
            uint16_t relay_port = bpf2socks_udp_sockaddr_port(&channel->relay_addr);
            if (bpf2socks_udp_relay_port_needs_claim(worker, relay_port)) {
                if (!bpf2socks_udp_relay_port_claim(worker->udp_relay_registry, relay_port)) {
                    /* Rebuilt after the usual delay; queries use the session path meanwhile. */
                    ++worker->udp_stats.udp_relay_port_collisions;
                    return -1;
                }
                channel->relay_port = relay_port;
                channel->relay_port_claimed = true;
            }
            int udp_fd = socket(
                channel->relay_addr.ss_family,
                SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            if (udp_fd < 0) return -1;
            bpf2socks_socket_tune_buffers(
                udp_fd,
                worker->config->udp_socket_buffer_size,
                worker->config->udp_socket_buffer_size);
            channel->udp_fd = udp_fd;
            channel->relay_connected = bpf2socks_udp_relay_connect(udp_fd, &channel->relay_addr, channel->relay_addr_len);
            channel->relay_ref.kind = BPF2SOCKS_UDP_FD_DNS_RELAY;
            channel->relay_ref.fd = udp_fd;
            channel->relay_ref.session = NULL;
            channel->relay_ref.dns_channel_index = channel->index;
            if (bpf2socks_udp_epoll_add(state, udp_fd, &channel->relay_ref) < 0) {
                int saved = errno;
                close(udp_fd);
                channel->udp_fd = -1;
                errno = saved;
                return -1;
            }
            channel->stage = BPF2SOCKS_UDP_DNS_READY;
            channel->available = true;
            channel->next_rebuild_ms = 0U;
            channel->stage_started_ms = 0U;
            if (bpf2socks_udp_epoll_modify(
                    state, channel->tcp_fd, &channel->control_ref, EPOLLIN | EPOLLRDHUP) < 0) return -1;
            ++worker->udp_stats.udp_associate_creates;
            return 0;

        default:
            return 0;
    }
}

void bpf2socks_udp_dns_expire_handshakes(
    struct bpf2socks_udp_state *state,
    uint64_t now_ms) {
    for (uint32_t i = 0U; i < BPF2SOCKS_DNS_CHANNELS_PER_WORKER; ++i) {
        struct bpf2socks_udp_dns_channel *channel = &state->dns_channels[i];
        if (channel->stage == BPF2SOCKS_UDP_DNS_IDLE || channel->stage == BPF2SOCKS_UDP_DNS_READY) continue;
        if (channel->stage_started_ms == 0U) continue;
        if (now_ms - channel->stage_started_ms < BPF2SOCKS_DNS_HANDSHAKE_TIMEOUT_MILLISECONDS) continue;
        bpf2socks_udp_dns_close_channel(state, channel, now_ms);
    }
}

static int ensure_channel(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_dns_channel *channel,
    uint64_t now_ms) {
    if (channel != NULL && channel->available && channel->udp_fd >= 0 &&
        (worker->config->flow_metadata_token[0] ||
            (channel->tcp_fd >= 0 && bpf2socks_udp_control_fd_is_healthy(channel->tcp_fd)))) {
        ++worker->udp_stats.udp_associate_reuses;
        return 0;
    }
    if (channel != NULL && channel->stage != BPF2SOCKS_UDP_DNS_IDLE &&
        channel->stage != BPF2SOCKS_UDP_DNS_READY) {
        errno = EAGAIN;
        return -1;
    }
    if (channel != NULL &&
        (channel->available || channel->tcp_fd >= 0 || channel->udp_fd >= 0)) {
        bpf2socks_udp_dns_close_channel(state, channel, now_ms);
    }
    return open_dns_channel(state, worker, channel, now_ms);
}

struct bpf2socks_udp_dns_channel *bpf2socks_udp_dns_select_channel(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    uint64_t now_ms,
    bool *batch_ready) {
    if (state == NULL || worker == NULL) return NULL;
    uint32_t start = state->next_dns_channel % BPF2SOCKS_DNS_CHANNELS_PER_WORKER;
    for (uint32_t attempt = 0U; attempt < BPF2SOCKS_DNS_CHANNELS_PER_WORKER; ++attempt) {
        uint32_t index = (start + attempt) % BPF2SOCKS_DNS_CHANNELS_PER_WORKER;
        struct bpf2socks_udp_dns_channel *channel = &state->dns_channels[index];
        /* Do not close and recycle a channel's transactions while this batch borrows them. */
        if (batch_ready[index] || ensure_channel(state, worker, channel, now_ms) == 0) {
            if (batch_ready[index]) ++worker->udp_stats.udp_associate_reuses;
            batch_ready[index] = true;
            state->next_dns_channel = (index + 1U) % BPF2SOCKS_DNS_CHANNELS_PER_WORKER;
            return channel;
        }
    }
    return NULL;
}
