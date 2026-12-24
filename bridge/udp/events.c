// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "bridge/udp/events.h"
#include "bridge/udp/session.h"
#include "bridge/udp/state.h"
#include "fastpath/udp.h"
#include "fastpath/uring/uring.h"

#include <errno.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>

bool bpf2socks_udp_control_fd_is_healthy(int fd) {
    uint8_t byte = 0U;
    ssize_t received = recv(fd, &byte, sizeof(byte), MSG_PEEK | MSG_DONTWAIT);
    if (received == 0) return false;
    if (received > 0) return false;
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

bool bpf2socks_udp_control_event_is_failure(int fd, uint32_t events) {
    if ((events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) != 0U) return true;
    return (events & EPOLLIN) != 0U && !bpf2socks_udp_control_fd_is_healthy(fd);
}

int bpf2socks_udp_epoll_add_events(struct bpf2socks_udp_state *state, int fd, struct bpf2socks_udp_fd_ref *ref, uint32_t events) {
    if (state->epoll_fd < 0 || fd < 0 || ref == NULL) return 0;
    struct epoll_event event;
    memset(&event, 0, sizeof(event));
    event.events = events | EPOLLERR | EPOLLHUP;
    ref->generation = ++state->next_event_generation;
    event.data.ptr = ref;
    return epoll_ctl(state->epoll_fd, EPOLL_CTL_ADD, fd, &event);
}

int bpf2socks_udp_epoll_modify(struct bpf2socks_udp_state *state, int fd, struct bpf2socks_udp_fd_ref *ref, uint32_t events) {
    if (state->epoll_fd < 0 || fd < 0 || ref == NULL) return 0;
    struct epoll_event event;
    memset(&event, 0, sizeof(event));
    event.events = events | EPOLLERR | EPOLLHUP;
    event.data.ptr = ref;
    return epoll_ctl(state->epoll_fd, EPOLL_CTL_MOD, fd, &event);
}

int bpf2socks_udp_epoll_add(struct bpf2socks_udp_state *state, int fd, struct bpf2socks_udp_fd_ref *ref) {
    return bpf2socks_udp_epoll_add_events(state, fd, ref, EPOLLIN);
}

void bpf2socks_udp_epoll_remove(struct bpf2socks_udp_state *state, int fd) {
    if (state == NULL || state->epoll_fd < 0 || fd < 0) return;
    (void)epoll_ctl(state->epoll_fd, EPOLL_CTL_DEL, fd, NULL);
}

static int add_session_udp_epoll_fd(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session) {
    size_t index = bpf2socks_udp_session_index(state, session);
    if (index >= state->session_cap) {
        errno = EINVAL;
        return -1;
    }
    struct bpf2socks_udp_fd_ref *ref = &state->session_refs[index].relay;
    ref->kind = BPF2SOCKS_UDP_FD_SESSION_RELAY;
    ref->fd = session->udp_fd;
    ref->session = session;
    bpf2socks_udp_select_session(state->fastpath, session);
    session->ring_relay = session->ring_relay && state->uring;
    if (session->ring_relay) {
        /* Store a slot number and generation, never a borrowed pointer, in the CQ. */
        ref->generation = (++state->next_event_generation << 32) | (index + 1);
        return bpf2socks_uring_subscribe(state, session);
    }
    return bpf2socks_udp_epoll_add(state, session->udp_fd, ref);
}

int bpf2socks_udp_epoll_add_session_control(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session, uint32_t events) {
    size_t index = bpf2socks_udp_session_index(state, session);
    if (index >= state->session_cap) {
        errno = EINVAL;
        return -1;
    }
    struct bpf2socks_udp_fd_ref *ref = &state->session_refs[index].control;
    ref->kind = BPF2SOCKS_UDP_FD_SESSION_CONTROL;
    ref->fd = session->tcp_fd;
    ref->session = session;
    return bpf2socks_udp_epoll_add_events(state, session->tcp_fd, ref, events);
}

int bpf2socks_udp_epoll_switch_session_to_relay(struct bpf2socks_udp_state *state, struct bpf2socks_udp_client_session *session) {
    size_t index = bpf2socks_udp_session_index(state, session);
    if (index >= state->session_cap) {
        errno = EINVAL;
        return -1;
    }
    struct bpf2socks_udp_fd_ref *control_ref = &state->session_refs[index].control;
    if (session->tcp_fd >= 0 &&
        bpf2socks_udp_epoll_modify(state, session->tcp_fd, control_ref, EPOLLIN | EPOLLRDHUP) < 0) {
        return -1;
    }
    return add_session_udp_epoll_fd(state, session);
}
