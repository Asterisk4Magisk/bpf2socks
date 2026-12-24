// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "bridge/tcp/internal.h"
#include "core/log.h"
#include "core/socket_util.h"
#include "core/stop_event.h"
#include "core/util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define BPF2SOCKS_TCP_EVENTS 256

#define BPF2SOCKS_TCP_RELAY_EVENTS (EPOLLERR | EPOLLHUP | EPOLLRDHUP)
/*
 * Before the relay starts, a client half-close is not fatal: its data and FIN
 * stay queued until splicing begins, so only errors and full hangups matter.
 */
#define BPF2SOCKS_TCP_HANDSHAKE_CLIENT_EVENTS (EPOLLERR | EPOLLHUP)

/* Fallback retry while descriptors held by other processes keep accept() failing. */
#define BPF2SOCKS_TCP_FD_BACKOFF_MILLISECONDS 1000

static void release_tcp_session(struct tcp_connection *connection);

/* Each phase has one timeout, so creation/activity order is also expiry order.
 * Reuse the active links for both queues, including relays without a timer. */
static void active_remove(struct tcp_connection *connection) {
    struct tcp_queue *queue = connection->queue;
    if (connection->active_prev) connection->active_prev->active_next = connection->active_next;
    else queue->head = connection->active_next;
    if (connection->active_next) connection->active_next->active_prev = connection->active_prev;
    else queue->tail = connection->active_prev;
    connection->queue = NULL;
}

static void active_append(struct tcp_queue *queue, struct tcp_connection *connection, uint32_t timeout_ms) {
    connection->deadline_ms = timeout_ms ? bpf2socks_now_ms() + timeout_ms : BPF2SOCKS_NO_DEADLINE;
    if (connection == queue->tail) return;
    if (connection->queue != NULL) active_remove(connection);
    connection->queue = queue;
    connection->active_prev = queue->tail;
    connection->active_next = NULL;
    if (queue->tail) queue->tail->active_next = connection;
    else queue->head = connection;
    queue->tail = connection;
}

static void closed_add(struct tcp_worker_state *state, struct tcp_connection *connection) {
    connection->next = state->closed;
    state->closed = connection;
}

/*
 * Makes the next close() send an RST, so the peer reads a failure
 * (ECONNRESET) instead of an orderly EOF it could mistake for a complete
 * stream or a server that simply closed.
 */
static void reset_on_close(int fd) {
    if (fd < 0) return;
    struct linger linger = {.l_onoff = 1, .l_linger = 0};
    (void)setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger));
}

static void free_connection(struct tcp_connection *connection) {
    if (connection == NULL) return;
    bpf2socks_close_fd(&connection->client_fd);
    bpf2socks_close_fd(&connection->upstream_fd);
    bpf2socks_tcp_pipe_release(connection->pipe_pool, &connection->client_to_upstream);
    bpf2socks_tcp_pipe_release(connection->pipe_pool, &connection->upstream_to_client);
    free(connection);
}

static void free_closed_connections(struct tcp_worker_state *state) {
    struct tcp_connection *connection = state->closed;
    state->closed = NULL;
    /* Closing connections frees descriptors: retry paused listeners right away. */
    if (connection != NULL && state->listeners_paused) state->listeners_resume_ms = 0U;
    while (connection != NULL) {
        struct tcp_connection *next = connection->next;
        free_connection(connection);
        connection = next;
    }
}

void bpf2socks_tcp_close(struct tcp_worker_state *state, struct tcp_connection *connection) {
    if (connection == NULL || connection->closing) return;
    connection->closing = true;
    connection->client_ref.connection = NULL;
    connection->upstream_ref.connection = NULL;
    active_remove(connection);
    release_tcp_session(connection);
    if (connection->client_fd >= 0) {
        (void)epoll_ctl(state->worker->epoll_fd, EPOLL_CTL_DEL, connection->client_fd, NULL);
        close(connection->client_fd);
        connection->client_fd = -1;
    }
    if (connection->upstream_fd >= 0) {
        (void)epoll_ctl(state->worker->epoll_fd, EPOLL_CTL_DEL, connection->upstream_fd, NULL);
        close(connection->upstream_fd);
        connection->upstream_fd = -1;
    }
    closed_add(state, connection);
}

/* One side failed or was reset: close it and reset the other side's peer. */
void bpf2socks_tcp_reset(
    struct tcp_worker_state *state,
    struct tcp_connection *connection,
    enum tcp_side failed_side) {
    if (connection == NULL || connection->closing) return;
    reset_on_close(failed_side == TCP_SIDE_CLIENT ? connection->upstream_fd : connection->client_fd);
    bpf2socks_tcp_close(state, connection);
}

static void close_all_active(struct tcp_worker_state *state) {
    while (state->handshakes.head) bpf2socks_tcp_close(state, state->handshakes.head);
    while (state->relays.head) bpf2socks_tcp_close(state, state->relays.head);
    free_closed_connections(state);
}

static uint64_t tcp_next_deadline(const struct tcp_worker_state *state) {
    uint64_t next = state->listeners_paused ? state->listeners_resume_ms : BPF2SOCKS_NO_DEADLINE;
    if (state->handshakes.head) bpf2socks_deadline_note(&next, state->handshakes.head->deadline_ms);
    if (state->relays.head) bpf2socks_deadline_note(&next, state->relays.head->deadline_ms);
    return next;
}

static void expire_tcp_connections(struct tcp_worker_state *state, uint64_t now_ms) {
    while (state->handshakes.head && state->handshakes.head->deadline_ms <= now_ms) {
        ++state->worker->tcp_stats.tcp_connect_timeouts;
        bpf2socks_tcp_reset(state, state->handshakes.head, TCP_SIDE_UPSTREAM);
    }
    while (state->relays.head && state->relays.head->deadline_ms <= now_ms) {
        ++state->worker->tcp_stats.tcp_idle_timeouts;
        bpf2socks_tcp_close(state, state->relays.head);
    }
}

static bool reserve_tcp_session(struct bpf2socks_bridge_worker *worker) {
    if (worker == NULL || worker->tcp_session_budget == NULL) return false;
    struct bpf2socks_tcp_budget *budget = worker->tcp_session_budget;
    size_t used = atomic_load_explicit(&budget->used, memory_order_relaxed);
    while (used < budget->cap) {
        if (atomic_compare_exchange_weak_explicit(
                &budget->used,
                &used,
                used + 1U,
                memory_order_acq_rel,
                memory_order_relaxed)) {
            return true;
        }
    }
    return false;
}

static void release_tcp_session_budget(struct bpf2socks_bridge_worker *worker) {
    if (worker == NULL || worker->tcp_session_budget == NULL) {
        return;
    }
    (void)atomic_fetch_sub_explicit(
        &worker->tcp_session_budget->used,
        1U,
        memory_order_acq_rel);
}

static void release_tcp_session(struct tcp_connection *connection) {
    if (connection == NULL || !connection->session_reserved) return;
    release_tcp_session_budget(connection->worker);
    connection->session_reserved = false;
}

static void tune_tcp_socket(int fd, const struct bpf2socks_runtime_config *config) {
    bpf2socks_socket_tune_tcp_buffers(fd, config);
    bpf2socks_socket_tune_tcp_latency(fd, false);
}

static void tune_upstream_tcp_socket(int fd, const struct bpf2socks_runtime_config *config) {
    bpf2socks_socket_tune_tcp_buffers(fd, config);
    bpf2socks_socket_tune_tcp_latency(fd, true);
}

/*
 * A hotspot client can leave without closing its connections, and idle
 * connections are not timed out by default. Keepalive probes find such a
 * peer instead: after 60 s of silence, six unanswered probes 10 s apart reset
 * the connection. Local clients close with their process and need none.
 */
static void enable_remote_client_keepalive(int fd, const struct sockaddr_storage *peer) {
    if (bpf2socks_sockaddr_is_loopback(peer)) return;
    int on = 1;
    int idle_seconds = 60;
    int interval_seconds = 10;
    int probes = 6;
    (void)setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle_seconds, sizeof(idle_seconds));
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &interval_seconds, sizeof(interval_seconds));
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &probes, sizeof(probes));
}

static int connect_nonblocking_addr(
    struct bpf2socks_bridge_worker *worker,
    const struct sockaddr *addr,
    socklen_t addr_len,
    enum tcp_stage *stage) {
    if (addr == NULL || addr_len == 0U || stage == NULL) {
        errno = EINVAL;
        return -1;
    }
    int fd = socket(addr->sa_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    tune_upstream_tcp_socket(fd, worker != NULL ? worker->config : NULL);
    if (bpf2socks_socket_connect(fd, addr, addr_len) == 0) {
        *stage = TCP_STAGE_REQUEST_WRITE;
        return fd;
    }
    if (errno == EINPROGRESS) {
        *stage = TCP_STAGE_CONNECTING;
        return fd;
    }
    int saved = errno;
    close(fd);
    errno = saved;
    return -1;
}

static int set_fd_events(struct tcp_worker_state *state, struct tcp_fd_ref *ref, uint32_t events) {
    int fd = ref->fd;
    if (ref->events == events) return 0;
    if (events == 0U) {
        if (epoll_ctl(state->worker->epoll_fd, EPOLL_CTL_DEL, fd, NULL) != 0) return -1;
        ref->events = 0U;
        return 0;
    }
    struct epoll_event event;
    memset(&event, 0, sizeof(event));
    event.events = events;
    event.data.ptr = ref;
    int op = ref->events == 0U ? EPOLL_CTL_ADD : EPOLL_CTL_MOD;
    if (epoll_ctl(state->worker->epoll_fd, op, fd, &event) != 0) return -1;
    ref->events = events;
    return 0;
}

static int open_spare_fd(void) {
    return open("/dev/null", O_RDONLY | O_CLOEXEC);
}

static int set_listener_events(struct tcp_worker_state *state, uint32_t events) {
    if (set_fd_events(state, &state->listener4_ref, events) != 0 ||
        (state->listener6_ref.fd >= 0 && set_fd_events(state, &state->listener6_ref, events) != 0)) {
        state->listener_error = errno;
        return -1;
    }
    return 0;
}

static void pause_tcp_listeners(struct tcp_worker_state *state) {
    if (state->listeners_paused || set_listener_events(state, 0U) != 0) return;
    state->listeners_paused = true;
    state->listeners_resume_ms = bpf2socks_now_ms() + BPF2SOCKS_TCP_FD_BACKOFF_MILLISECONDS;
}

static void resume_tcp_listeners_if_due(struct tcp_worker_state *state, uint64_t now_ms) {
    if (!state->listeners_paused || now_ms < state->listeners_resume_ms) return;
    if (state->spare_fd < 0) {
        state->spare_fd = open_spare_fd();
        if (state->spare_fd < 0) {
            state->listeners_resume_ms = now_ms + BPF2SOCKS_TCP_FD_BACKOFF_MILLISECONDS;
            return;
        }
    }
    if (set_listener_events(state, EPOLLIN) == 0) state->listeners_paused = false;
}

static void handle_accept_fd_exhaustion(struct tcp_worker_state *state, int listener_fd) {
    if (state == NULL || state->worker == NULL) return;
    ++state->worker->tcp_stats.tcp_fd_exhaustions;
    bpf2socks_close_fd(&state->spare_fd);
    int client;
    do {
        client = bpf2socks_socket_accept4(listener_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    } while (client < 0 && errno == EINTR);
    if (client >= 0) close(client);
    state->spare_fd = open_spare_fd();
    pause_tcp_listeners(state);
}

static void record_fd_exhaustion(struct tcp_worker_state *state) {
    if (state == NULL || state->worker == NULL) return;
    ++state->worker->tcp_stats.tcp_fd_exhaustions;
    pause_tcp_listeners(state);
}

/*
 * Level-triggered epoll: never request readiness that cannot make progress.
 * EPOLLIN/EPOLLRDHUP are requested only while the side may still be read and
 * its pipe has room; otherwise a readable source with a full pipe, or a
 * half-closed source, would wake the worker continuously.
 */
static uint32_t relay_side_events(bool want_input, bool output_pending) {
    uint32_t events = 0U;
    if (want_input) events |= EPOLLIN | EPOLLRDHUP;
    if (output_pending) events |= EPOLLOUT;
    if (events != 0U) {
        events |= EPOLLERR | EPOLLHUP;
    }
    return events;
}

static bool splice_pipe_wants_input(const struct tcp_splice_pipe *pipe_state) {
    return !pipe_state->input_eof && !pipe_state->input_paused;
}

static uint32_t client_events(const struct tcp_connection *connection) {
    uint32_t events = BPF2SOCKS_TCP_HANDSHAKE_CLIENT_EVENTS;
    if (connection->stage == TCP_STAGE_RELAY) {
        events = relay_side_events(
            splice_pipe_wants_input(&connection->client_to_upstream),
            connection->upstream_to_client.queued > 0U);
    }
    return events;
}

static uint32_t upstream_events(const struct tcp_connection *connection) {
    uint32_t events = BPF2SOCKS_TCP_RELAY_EVENTS;
    switch (connection->stage) {
        case TCP_STAGE_CONNECTING:
        case TCP_STAGE_REQUEST_WRITE:
            events |= EPOLLOUT;
            break;
        case TCP_STAGE_REPLY_READ:
            events |= EPOLLIN;
            break;
        case TCP_STAGE_RELAY:
            events = relay_side_events(
                splice_pipe_wants_input(&connection->upstream_to_client),
                connection->client_to_upstream.queued > 0U);
            break;
    }
    return events;
}

static int update_connection_events(struct tcp_worker_state *state, struct tcp_connection *connection) {
    // A synchronous connect and metadata write can reach RELAY before
    // the first epoll event. Enqueue before registration so close can unlink.
    if (connection->stage == TCP_STAGE_RELAY) {
        uint32_t idle = state->worker->config->tcp_idle_timeout_milliseconds;
        if (connection->queue != &state->relays || (idle && connection->relay_progress)) {
            active_append(&state->relays, connection, idle);
            connection->relay_progress = false;
        }
    } else if (!connection->queue) {
        active_append(&state->handshakes, connection, state->worker->config->connect_timeout_milliseconds);
    }
    if (set_fd_events(state, &connection->client_ref, client_events(connection)) != 0) return -1;
    return set_fd_events(state, &connection->upstream_ref, upstream_events(connection));
}

static struct tcp_connection *create_connection(struct tcp_worker_state *state, int client_fd,
    const struct bpf2socks_sockaddr *dst, uint32_t uid) {
    struct tcp_connection *connection = calloc(1U, sizeof(*connection));
    if (connection == NULL) {
        int saved = errno;
        close(client_fd);
        errno = saved;
        return NULL;
    }
    connection->client_fd = client_fd;
    connection->upstream_fd = -1;
    bpf2socks_tcp_pipe_init(&connection->client_to_upstream);
    bpf2socks_tcp_pipe_init(&connection->upstream_to_client);
    connection->worker = state->worker;
    connection->pipe_pool = &state->pipe_pool;
    connection->client_ref.connection = connection;
    connection->client_ref.side = TCP_SIDE_CLIENT;
    connection->client_ref.fd = client_fd;
    connection->upstream_ref.connection = connection;
    connection->upstream_ref.side = TCP_SIDE_UPSTREAM;
    connection->target = *dst;
    connection->owner_uid = uid;

    connection->upstream_fd = connect_nonblocking_addr(
        state->worker,
        (const struct sockaddr *)&state->worker->socks_addr,
        state->worker->socks_addr_len,
        &connection->stage);
    if (connection->upstream_fd < 0) {
        int saved = errno;
        reset_on_close(connection->client_fd);
        free_connection(connection);
        errno = saved;
        return NULL;
    }
    connection->upstream_ref.fd = connection->upstream_fd;
    if (connection->stage == TCP_STAGE_REQUEST_WRITE) {
        /* Connected (or TFO-deferred) already: write the handshake now. */
        if (bpf2socks_tcp_handshake_start(connection) < 0 || bpf2socks_tcp_handshake_flush(connection) < 0) {
            int saved = errno;
            reset_on_close(connection->client_fd);
            free_connection(connection);
            errno = saved;
            return NULL;
        }
    }
    return connection;
}

static void accept_ready_clients(struct tcp_worker_state *state, int listener_fd) {
    /* Bound a burst so established streams and deadlines still get serviced. */
    for (unsigned accepted = 0U; accepted < BPF2SOCKS_TCP_EVENTS && !bpf2socks_stop_requested(); ++accepted) {
        struct sockaddr_storage peer;
        socklen_t peer_len = sizeof(peer);
        memset(&peer, 0, sizeof(peer));
        int client = bpf2socks_socket_accept4(
            listener_fd,
            (struct sockaddr *)&peer,
            &peer_len,
            SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (client < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        if (client < 0 && errno == EINTR) continue;
        if (client < 0) {
            if (errno == EMFILE || errno == ENFILE) {
                handle_accept_fd_exhaustion(state, listener_fd);
                return;
            }
            BPF2SOCKS_LOG_THROTTLED("accept4 failed: errno=%d", errno);
            if (errno != ECONNABORTED) pause_tcp_listeners(state);
            return;
        }
        ++state->worker->tcp_stats.tcp_accepts;
        tune_tcp_socket(client, state->worker->config);
        enable_remote_client_keepalive(client, &peer);

        struct bpf2socks_sockaddr dst;
        uint32_t uid = UINT32_MAX;
        if (bpf2socks_tcp_original_dst(client, &peer, state->worker, &dst, &uid) < 0) {
            BPF2SOCKS_LOG_THROTTLED("missing TCP original destination: errno=%d", errno);
            reset_on_close(client);
            close(client);
            continue;
        }
        if (!reserve_tcp_session(state->worker)) {
            ++state->worker->tcp_stats.tcp_drops_capacity;
            reset_on_close(client);
            close(client);
            continue;
        }

        struct tcp_connection *connection = create_connection(state, client, &dst, uid);
        if (connection == NULL) {
            int saved = errno;
            release_tcp_session_budget(state->worker);
            if (saved == EMFILE || saved == ENFILE) {
                record_fd_exhaustion(state);
                return;
            }
            ++state->worker->tcp_stats.tcp_connect_failures;
            BPF2SOCKS_LOG_THROTTLED("SOCKS5 TCP upstream connect failed: errno=%d", saved);
            continue;
        }
        connection->session_reserved = true;

        if (update_connection_events(state, connection) != 0) {
            int saved = errno;
            bpf2socks_tcp_close(state, connection);
            if (saved == EMFILE || saved == ENFILE) {
                record_fd_exhaustion(state);
                return;
            }
        }
    }
}

static void handle_client_event(struct tcp_worker_state *state, struct tcp_connection *connection, uint32_t events) {
    if ((events & EPOLLERR) != 0) {
        bpf2socks_tcp_reset(state, connection, TCP_SIDE_CLIENT);
    } else if ((events & BPF2SOCKS_TCP_HANDSHAKE_CLIENT_EVENTS) != 0) {
        bpf2socks_tcp_close(state, connection);
    }
}

static void handle_connection_event(struct tcp_worker_state *state, struct tcp_fd_ref *ref, uint32_t events) {
    if (ref == NULL) return;
    if (ref->side == TCP_SIDE_LISTENER) {
        if (events & (EPOLLHUP | EPOLLERR)) state->listener_error = EIO;
        else if (!state->listeners_paused && (events & EPOLLIN)) accept_ready_clients(state, ref->fd);
        return;
    }
    if (ref->connection == NULL) return;
    struct tcp_connection *connection = ref->connection;
    if (connection->stage == TCP_STAGE_RELAY) {
        bpf2socks_tcp_splice_event(state, connection, ref->side, events);
    } else if (ref->side == TCP_SIDE_CLIENT) {
        handle_client_event(state, connection, events);
    } else {
        bpf2socks_tcp_handshake_event(state, connection, events);
    }
    if (connection->closing) return;
    if (update_connection_events(state, connection) != 0) {
        bpf2socks_tcp_close(state, connection);
    }
}

int bpf2socks_bridge_tcp_run(struct bpf2socks_bridge_worker *worker) {
    if (worker == NULL || worker->tcp4_listener_fd < 0) return -1;
    int epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd < 0) return -1;
    worker->epoll_fd = epoll_fd;

    struct epoll_event stop_event;
    memset(&stop_event, 0, sizeof(stop_event));
    stop_event.events = EPOLLIN;
    int stop_fd = bpf2socks_stop_event_fd();
    if (stop_fd < 0 || epoll_ctl(epoll_fd, EPOLL_CTL_ADD, stop_fd, &stop_event) != 0) {
        int saved = stop_fd < 0 ? EINVAL : errno;
        close(epoll_fd);
        worker->epoll_fd = -1;
        errno = saved;
        return -1;
    }

    struct tcp_worker_state state;
    memset(&state, 0, sizeof(state));
    state.worker = worker;
    state.listener4_ref.side = TCP_SIDE_LISTENER;
    state.listener4_ref.fd = worker->tcp4_listener_fd;
    state.listener6_ref.side = TCP_SIDE_LISTENER;
    state.listener6_ref.fd = worker->tcp6_listener_fd;
    state.spare_fd = -1;

    if (set_listener_events(&state, EPOLLIN) != 0) {
        close(epoll_fd);
        worker->epoll_fd = -1;
        errno = state.listener_error;
        return -1;
    }
    state.spare_fd = open_spare_fd();
    if (state.spare_fd < 0) {
        int saved = errno;
        close(epoll_fd);
        worker->epoll_fd = -1;
        errno = saved;
        return -1;
    }

    int result = 0;
    int wait_errno = 0;
    struct epoll_event events[BPF2SOCKS_TCP_EVENTS];
    while (!bpf2socks_stop_requested()) {
        uint64_t next = tcp_next_deadline(&state);
        uint64_t now_ms = next == BPF2SOCKS_NO_DEADLINE ? 0U : bpf2socks_now_ms();
        int timeout = bpf2socks_deadline_wait_timeout(next, now_ms, worker->stats_snapshot_mutex_initialized);
        int ready = epoll_wait(epoll_fd, events, BPF2SOCKS_TCP_EVENTS, timeout);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0) {
            wait_errno = errno;
            result = -1;
            break;
        }
        if (bpf2socks_stop_requested()) break;
        for (int i = 0; i < ready; ++i) {
            handle_connection_event(&state, events[i].data.ptr, events[i].events);
        }
        if (tcp_next_deadline(&state) != BPF2SOCKS_NO_DEADLINE || worker->stats_snapshot_mutex_initialized) {
            now_ms = bpf2socks_now_ms();
            expire_tcp_connections(&state, now_ms);
            bpf2socks_bridge_publish_stats(worker, false, now_ms, &state.next_stats_publish_ms);
        }
        free_closed_connections(&state);
        resume_tcp_listeners_if_due(&state, now_ms);
        if (state.listener_error != 0) {
            result = -1;
            wait_errno = state.listener_error;
            break;
        }
    }

    close_all_active(&state);
    bpf2socks_tcp_pipe_pool_close(&state.pipe_pool);
    bpf2socks_bridge_publish_stats(worker, false, 0U, NULL);
    bpf2socks_close_fd(&state.spare_fd);
    close(epoll_fd);
    worker->epoll_fd = -1;
    if (result != 0) errno = wait_errno;
    return result;
}
