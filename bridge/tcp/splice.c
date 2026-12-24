// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "bridge/tcp/internal.h"
#include "core/util.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#define BPF2SOCKS_TCP_SPLICE_CHUNK 65536U
/* Requested relay pipe capacity; the kernel keeps the default when refused. */
#define BPF2SOCKS_TCP_PIPE_SIZE 262144

void bpf2socks_tcp_pipe_init(struct tcp_splice_pipe *pipe_state) {
    pipe_state->read_fd = -1;
    pipe_state->write_fd = -1;
    pipe_state->capacity = BPF2SOCKS_TCP_SPLICE_CHUNK;
    pipe_state->queued = 0U;
    pipe_state->input_eof = false;
    pipe_state->input_paused = false;
    pipe_state->output_shutdown = false;
}

static int open_splice_pipe(struct tcp_pipe_pool *pool, struct tcp_splice_pipe *pipe_state) {
    bpf2socks_tcp_pipe_init(pipe_state);
    if (pool != NULL && pool->count > 0U) {
        --pool->count;
        pipe_state->read_fd = pool->read_fds[pool->count];
        pipe_state->write_fd = pool->write_fds[pool->count];
        pipe_state->capacity = pool->capacities[pool->count];
        return 0;
    }
    int fds[2] = {-1, -1};
    if (pipe2(fds, O_NONBLOCK | O_CLOEXEC) != 0) return -1;
    pipe_state->read_fd = fds[0];
    pipe_state->write_fd = fds[1];
#ifdef F_SETPIPE_SZ
    int capacity = fcntl(fds[1], F_SETPIPE_SZ, BPF2SOCKS_TCP_PIPE_SIZE);
    if (capacity > 0) pipe_state->capacity = (size_t)capacity;
#endif
    return 0;
}

static void close_splice_pipe(struct tcp_splice_pipe *pipe_state) {
    bpf2socks_close_fd(&pipe_state->read_fd);
    bpf2socks_close_fd(&pipe_state->write_fd);
    pipe_state->queued = 0U;
    pipe_state->input_eof = true;
    pipe_state->input_paused = false;
    pipe_state->output_shutdown = true;
}

/* Only a pipe known to be empty may be reused; anything else is closed. */
void bpf2socks_tcp_pipe_release(struct tcp_pipe_pool *pool, struct tcp_splice_pipe *pipe_state) {
    if (pool != NULL && pipe_state->read_fd >= 0 && pipe_state->write_fd >= 0 &&
        pipe_state->queued == 0U && pool->count < BPF2SOCKS_TCP_PIPE_POOL_CAP) {
        pool->read_fds[pool->count] = pipe_state->read_fd;
        pool->write_fds[pool->count] = pipe_state->write_fd;
        pool->capacities[pool->count] = pipe_state->capacity;
        ++pool->count;
        pipe_state->read_fd = -1;
        pipe_state->write_fd = -1;
    }
    close_splice_pipe(pipe_state);
}

void bpf2socks_tcp_pipe_pool_close(struct tcp_pipe_pool *pool) {
    while (pool->count > 0U) {
        --pool->count;
        close(pool->read_fds[pool->count]);
        close(pool->write_fds[pool->count]);
    }
}

int bpf2socks_tcp_pipes_open(struct tcp_connection *connection) {
    if (open_splice_pipe(connection->pipe_pool, &connection->client_to_upstream) != 0) return -1;
    if (open_splice_pipe(connection->pipe_pool, &connection->upstream_to_client) != 0) {
        close_splice_pipe(&connection->client_to_upstream);
        return -1;
    }
    return 0;
}

static int shutdown_splice_target(int target_fd, struct tcp_splice_pipe *pipe_state) {
    if (!pipe_state->input_eof || pipe_state->queued > 0U || pipe_state->output_shutdown) return 0;
    if (shutdown(target_fd, SHUT_WR) != 0 && errno != ENOTCONN && errno != EPIPE) {
        return -1;
    }
    pipe_state->output_shutdown = true;
    return 0;
}

/*
 * Epoll is level-triggered, so a short splice ends the pass: any data left
 * behind reports EPOLLIN again. On EAGAIN with queued data, stop reading
 * until the next successful write frees pipe space. This also covers FIN
 * behind a full pipe, where FIONREAD would report zero.
 */
static int splice_socket_to_pipe(
    struct tcp_connection *connection,
    int source_fd,
    struct tcp_splice_pipe *pipe_state) {
    if (pipe_state->input_eof) return 0;
    while (true) {
        ssize_t moved = splice(
            source_fd,
            NULL,
            pipe_state->write_fd,
            NULL,
            pipe_state->capacity,
            SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
        if (moved > 0) {
            pipe_state->queued += (size_t)moved;
            connection->relay_progress = true;
            if ((size_t)moved < pipe_state->capacity) return 0;
            continue;
        }
        if (moved == 0) {
            pipe_state->input_eof = true;
            return 0;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (pipe_state->queued > 0U) pipe_state->input_paused = true;
            return 0;
        }
        return -1;
    }
}

static int splice_pipe_to_socket(
    struct tcp_connection *connection,
    int target_fd,
    struct tcp_splice_pipe *pipe_state,
    uint64_t *bytes_out) {
    while (pipe_state->queued > 0U) {
        size_t chunk = pipe_state->queued;
        if (chunk > pipe_state->capacity) chunk = pipe_state->capacity;
        ssize_t moved = splice(
            pipe_state->read_fd,
            NULL,
            target_fd,
            NULL,
            chunk,
            SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
        if (moved > 0) {
            pipe_state->queued -= (size_t)moved;
            pipe_state->input_paused = false;
            if (bytes_out != NULL) *bytes_out += (uint64_t)moved;
            connection->relay_progress = true;
            continue;
        }
        if (moved == 0) {
            return -1;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        return -1;
    }
    return shutdown_splice_target(target_fd, pipe_state);
}

static bool splice_pipe_complete(const struct tcp_splice_pipe *pipe_state) {
    return pipe_state->input_eof && pipe_state->queued == 0U && pipe_state->output_shutdown;
}

static bool relay_complete(const struct tcp_connection *connection) {
    return splice_pipe_complete(&connection->client_to_upstream) &&
        splice_pipe_complete(&connection->upstream_to_client);
}

/* On failure, *failed_side names the socket that could not be written. */
static int flush_relay_pipes(struct tcp_connection *connection, enum tcp_side *failed_side) {
    if (splice_pipe_to_socket(
            connection,
            connection->upstream_fd,
            &connection->client_to_upstream,
            &connection->worker->tcp_stats.tcp_bytes_client_to_upstream) < 0) {
        *failed_side = TCP_SIDE_UPSTREAM;
        return -1;
    }
    if (splice_pipe_to_socket(
            connection,
            connection->client_fd,
            &connection->upstream_to_client,
            &connection->worker->tcp_stats.tcp_bytes_upstream_to_client) < 0) {
        *failed_side = TCP_SIDE_CLIENT;
        return -1;
    }
    return 0;
}

void bpf2socks_tcp_splice_event(
    struct tcp_worker_state *state,
    struct tcp_connection *connection,
    enum tcp_side side,
    uint32_t events) {
    /* A reset or error on one side resets the other instead of ending it with a FIN. */
    if ((events & EPOLLERR) != 0) {
        bpf2socks_tcp_reset(state, connection, side);
        return;
    }

    if (side == TCP_SIDE_CLIENT) {
        if ((events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0 &&
            splice_socket_to_pipe(connection, connection->client_fd, &connection->client_to_upstream) < 0) {
            bpf2socks_tcp_reset(state, connection, TCP_SIDE_CLIENT);
            return;
        }
    } else if (side == TCP_SIDE_UPSTREAM) {
        if ((events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0 &&
            splice_socket_to_pipe(connection, connection->upstream_fd, &connection->upstream_to_client) < 0) {
            bpf2socks_tcp_reset(state, connection, TCP_SIDE_UPSTREAM);
            return;
        }
    }

    enum tcp_side failed_side = TCP_SIDE_CLIENT;
    if (flush_relay_pipes(connection, &failed_side) < 0) {
        bpf2socks_tcp_reset(state, connection, failed_side);
        return;
    }
    if (relay_complete(connection)) {
        bpf2socks_tcp_close(state, connection);
    }
}
