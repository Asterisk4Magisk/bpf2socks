// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "bridge/tcp/internal.h"
#include "bridge/protocol/socks5.h"
#include "core/flow_metadata.h"

#include <errno.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

int bpf2socks_tcp_handshake_start(struct tcp_connection *connection) {
    const char *token = connection->worker->config->flow_metadata_token;
    if (token[0]) {
        struct sockaddr_storage source, destination;
        socklen_t source_len = sizeof(source);
        if (getpeername(connection->client_fd, (void *)&source, &source_len) ||
            bpf2socks_flow_sockaddr(&connection->target, &destination))
            return -1;
        connection->handshake_length =
            flow_metadata_encode(connection->handshake, sizeof(connection->handshake),
                (void *)&source, (void *)&destination, 0, connection->owner_uid, token);
        if (!connection->handshake_length) {
            errno = EINVAL;
            return -1;
        }
        connection->handshake_offset = 0;
        connection->stage = TCP_STAGE_REQUEST_WRITE;
        return 0;
    }
    size_t length = bpf2socks_socks5_build_hello(connection->handshake, sizeof(connection->handshake));
    size_t request_length = bpf2socks_socks5_build_connect_request(
        connection->handshake + length,
        sizeof(connection->handshake) - length,
        &connection->target);
    if (length == 0U || request_length == 0U) return -1;
    length += request_length;
    connection->handshake_length = length;
    connection->handshake_offset = 0U;
    connection->stage = TCP_STAGE_REQUEST_WRITE;
    return 0;
}

int bpf2socks_tcp_handshake_flush(struct tcp_connection *connection) {
    while (connection->handshake_offset < connection->handshake_length) {
        ssize_t sent = send(
            connection->upstream_fd,
            connection->handshake + connection->handshake_offset,
            connection->handshake_length - connection->handshake_offset,
            MSG_DONTWAIT | MSG_NOSIGNAL);
        if (sent < 0 && errno == EINTR) continue;
        if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
        if (sent <= 0) return -1;
        connection->handshake_offset += (size_t)sent;
    }
    connection->response_length = 0U;
    if (connection->worker->config->flow_metadata_token[0]) {
        if (bpf2socks_tcp_pipes_open(connection) < 0) return -1;
        connection->stage = TCP_STAGE_RELAY;
        return 0;
    }
    connection->stage = TCP_STAGE_REPLY_READ;
    return 0;
}

/*
 * The hello and CONNECT request were pipelined, so read both replies with as
 * few recv() calls as possible. Bytes past the replies are early upstream
 * payload; they are queued into the upstream-to-client pipe.
 */
static int read_pipelined_replies(struct tcp_connection *connection) {
    for (;;) {
        size_t room = sizeof(connection->response) - connection->response_length;
        if (room == 0U) {
            errno = EPROTO;
            return -1;
        }
        ssize_t received = recv(
            connection->upstream_fd,
            connection->response + connection->response_length,
            room,
            MSG_DONTWAIT);
        if (received < 0 && errno == EINTR) continue;
        if (received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
        if (received <= 0) return -1;
        connection->response_length += (size_t)received;

        const uint8_t *response = connection->response;
        size_t length = connection->response_length;
        if (length >= 2U && (response[0] != 0x05 || response[1] != 0x00)) {
            errno = EPROTO;
            return -1;
        }
        /* The CONNECT reply follows the 2-byte method reply. */
        size_t needed = length > 2U ? bpf2socks_socks5_reply_length(response + 2U, length - 2U) : 0U;
        if (needed != 0U && needed != SIZE_MAX) needed += 2U;
        if (needed == SIZE_MAX) {
            errno = EPROTO;
            return -1;
        }
        if (needed != 0U && length >= needed) {
            connection->response_expected = needed;
            return 1;
        }
        /* A short read drained the socket; wait for the rest. */
        if ((size_t)received < room) return 0;
    }
}

static int finish_pipelined_replies(struct tcp_connection *connection) {
    if (bpf2socks_tcp_pipes_open(connection) < 0) return -1;
    size_t extra = connection->response_length - connection->response_expected;
    if (extra > 0U) {
        ssize_t written = write(
            connection->upstream_to_client.write_fd,
            connection->response + connection->response_expected,
            extra);
        if (written != (ssize_t)extra) {
            if (written >= 0) errno = EIO;
            return -1;
        }
        connection->upstream_to_client.queued += extra;
    }
    connection->stage = TCP_STAGE_RELAY;
    return 0;
}

void bpf2socks_tcp_handshake_event(
    struct tcp_worker_state *state,
    struct tcp_connection *connection,
    uint32_t events) {
    if ((events & EPOLLERR) != 0) {
        bpf2socks_tcp_reset(state, connection, TCP_SIDE_UPSTREAM);
        return;
    }
    /*
     * An upstream that sends its replies, early payload and FIN together
     * reports a hangup along with them. Read what arrived first; the hangup
     * only fails the connection if the replies are still incomplete.
     */
    bool hangup = (events & (EPOLLHUP | EPOLLRDHUP)) != 0;
    bool readable = (events & EPOLLIN) != 0 || hangup;
    int result = 0;
    /*
     * A failed connect surfaces as the first send() error, so no SO_ERROR
     * round trip is needed before writing the handshake.
     */
    if (connection->stage == TCP_STAGE_CONNECTING && (events & EPOLLOUT) != 0) {
        result = bpf2socks_tcp_handshake_start(connection);
    }
    if (result == 0 && connection->stage == TCP_STAGE_REQUEST_WRITE && (events & EPOLLOUT) != 0) {
        result = bpf2socks_tcp_handshake_flush(connection);
    }
    if (result == 0 && connection->stage == TCP_STAGE_REPLY_READ && readable) {
        result = read_pipelined_replies(connection);
        result = result > 0 ? finish_pipelined_replies(connection) : result;
    }
    if (result == 0 && hangup && connection->stage != TCP_STAGE_RELAY) {
        errno = ECONNRESET;
        result = -1;
    }
    if (result < 0) {
        /* The SOCKS5 server refused or dropped the connection before relaying. */
        ++state->worker->tcp_stats.tcp_connect_failures;
        bpf2socks_tcp_reset(state, connection, TCP_SIDE_UPSTREAM);
    }
}
