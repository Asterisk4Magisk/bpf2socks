// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BRIDGE_TCP_INTERNAL_H
#define BPF2SOCKS_BRIDGE_TCP_INTERNAL_H

#include "bridge/internal.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BPF2SOCKS_TCP_HANDSHAKE_CAP 92U
/* Method reply (2) plus the largest CONNECT reply (4 + 1 + 255 + 2). */
#define BPF2SOCKS_TCP_RESPONSE_CAP 264U

enum tcp_stage {
    TCP_STAGE_CONNECTING,
    /* The method hello and the CONNECT request are written together. */
    TCP_STAGE_REQUEST_WRITE,
    TCP_STAGE_REPLY_READ,
    TCP_STAGE_RELAY,
};

enum tcp_side {
    TCP_SIDE_LISTENER,
    TCP_SIDE_CLIENT,
    TCP_SIDE_UPSTREAM,
};

struct tcp_connection;

struct tcp_queue {
    struct tcp_connection *head;
    struct tcp_connection *tail;
};

/* Empty relay pipes kept per worker so new relays skip pipe2/F_SETPIPE_SZ. */
struct tcp_pipe_pool {
    int read_fds[BPF2SOCKS_TCP_PIPE_POOL_CAP];
    int write_fds[BPF2SOCKS_TCP_PIPE_POOL_CAP];
    size_t capacities[BPF2SOCKS_TCP_PIPE_POOL_CAP];
    size_t count;
};

struct tcp_fd_ref {
    struct tcp_connection *connection;
    enum tcp_side side;
    int fd;
    uint32_t events;
};

struct tcp_splice_pipe {
    int read_fd;
    int write_fd;
    size_t capacity;
    size_t queued;
    bool input_eof;
    bool input_paused;
    bool output_shutdown;
};

struct tcp_connection {
    int client_fd;
    int upstream_fd;
    enum tcp_stage stage;
    bool closing;
    bool session_reserved;
    struct bpf2socks_bridge_worker *worker;
    struct tcp_pipe_pool *pipe_pool;
    struct tcp_fd_ref client_ref;
    struct tcp_fd_ref upstream_ref;
    struct tcp_splice_pipe client_to_upstream;
    struct tcp_splice_pipe upstream_to_client;
    struct bpf2socks_sockaddr target;
    uint32_t owner_uid;
    uint8_t handshake[BPF2SOCKS_TCP_HANDSHAKE_CAP];
    size_t handshake_length;
    size_t handshake_offset;
    uint8_t response[BPF2SOCKS_TCP_RESPONSE_CAP];
    size_t response_length;
    size_t response_expected;
    uint64_t deadline_ms;
    struct tcp_queue *queue;
    bool relay_progress;
    struct tcp_connection *active_prev;
    struct tcp_connection *active_next;
    struct tcp_connection *next;
};

struct tcp_worker_state {
    struct bpf2socks_bridge_worker *worker;
    struct tcp_fd_ref listener4_ref;
    struct tcp_fd_ref listener6_ref;
    struct tcp_queue handshakes;
    struct tcp_queue relays;
    struct tcp_connection *closed;
    struct tcp_pipe_pool pipe_pool;
    uint64_t next_stats_publish_ms;
    uint64_t listeners_resume_ms;
    int spare_fd;
    bool listeners_paused;
    int listener_error;
};

void bpf2socks_tcp_close(struct tcp_worker_state *state, struct tcp_connection *connection);
void bpf2socks_tcp_reset(
    struct tcp_worker_state *state,
    struct tcp_connection *connection,
    enum tcp_side failed_side);

int bpf2socks_tcp_original_dst(int client_fd, const struct sockaddr_storage *peer,
    struct bpf2socks_bridge_worker *worker, struct bpf2socks_sockaddr *dst, uint32_t *uid);

int bpf2socks_tcp_handshake_start(struct tcp_connection *connection);
int bpf2socks_tcp_handshake_flush(struct tcp_connection *connection);
void bpf2socks_tcp_handshake_event(
    struct tcp_worker_state *state,
    struct tcp_connection *connection,
    uint32_t events);

void bpf2socks_tcp_pipe_init(struct tcp_splice_pipe *pipe_state);
void bpf2socks_tcp_pipe_release(struct tcp_pipe_pool *pool, struct tcp_splice_pipe *pipe_state);
void bpf2socks_tcp_pipe_pool_close(struct tcp_pipe_pool *pool);
int bpf2socks_tcp_pipes_open(struct tcp_connection *connection);
void bpf2socks_tcp_splice_event(
    struct tcp_worker_state *state,
    struct tcp_connection *connection,
    enum tcp_side side,
    uint32_t events);

#endif
