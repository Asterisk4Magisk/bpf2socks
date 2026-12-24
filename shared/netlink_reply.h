// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

// Shared by bpf2socks and asteriskd.
#ifndef ASTERISK_NETLINK_REPLY_H
#define ASTERISK_NETLINK_REPLY_H

#include <errno.h>
#include <linux/netlink.h>
#include <poll.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

static inline int64_t asterisk_netlink_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0) return -1;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Validate the entire datagram before the caller consumes any records. */
static inline int asterisk_netlink_validate(const void *buffer, int length) {
    int remaining = length;
    const struct nlmsghdr *h = buffer;
    for (; remaining > 0 && NLMSG_OK(h, (unsigned)remaining); h = NLMSG_NEXT(h, remaining)) {
        if (h->nlmsg_flags & NLM_F_DUMP_INTR) { errno = EAGAIN; return -1; }
        if (h->nlmsg_type == NLMSG_OVERRUN) { errno = ENOBUFS; return -1; }
        if (h->nlmsg_type == NLMSG_ERROR && h->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr))) break;
        if (h->nlmsg_type != NLMSG_DONE) continue;
        if (NLMSG_ALIGN(h->nlmsg_len) != (unsigned)remaining) break;
        if (h->nlmsg_len == NLMSG_HDRLEN) continue;
        int status;
        if (h->nlmsg_len < NLMSG_LENGTH(sizeof(status))) break;
        memcpy(&status, NLMSG_DATA(h), sizeof(status));
        if (status) {
            errno = status < 0 && status >= -4095 ? -status : EPROTO;
            return -1;
        }
    }
    if (remaining || !length) { errno = EPROTO; return -1; }
    return length;
}

/* A single deadline covers every part of the reply, including retries. */
static inline int asterisk_netlink_receive(int fd, int stop_fd, int64_t deadline_ms, void *buffer, size_t size) {
    struct pollfd fds[] = {{.fd = fd, .events = POLLIN}, {.fd = stop_fd, .events = POLLIN}};
    for (;;) {
        int64_t now = asterisk_netlink_now_ms();
        if (now < 0) return -1;
        if (now >= deadline_ms) { errno = ETIMEDOUT; return -1; }
        int ready = poll(fds, 2, (int)(deadline_ms - now));
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0) return -1;
        if (!ready) { errno = ETIMEDOUT; return -1; }
        if (fds[1].revents) { errno = ECANCELED; return -1; }
        if (fds[0].revents & (POLLHUP | POLLNVAL)) { errno = EIO; return -1; }
        struct iovec iov = {.iov_base = buffer, .iov_len = size};
        struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
        ssize_t length = recvmsg(fd, &msg, MSG_DONTWAIT);
        if (length < 0 && errno == EINTR) continue;
        if (length < 0) return -1;
        if (msg.msg_flags & MSG_TRUNC) { errno = EMSGSIZE; return -1; }
        return asterisk_netlink_validate(buffer, (int)length);
    }
}

#endif
