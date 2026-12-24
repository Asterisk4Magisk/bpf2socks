// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "bpf/policy/netlink.h"
#include "shared/netlink_reply.h"

#include <errno.h>
#include <linux/netlink.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

int bpf2socks_netlink_wait(int fd, int stop_fd, int timeout_ms) {
    struct pollfd fds[] = {{.fd = fd, .events = POLLIN}, {.fd = stop_fd, .events = POLLIN}};
    int ready;
    do {
        ready = poll(fds, 2U, timeout_ms);
    } while (ready < 0 && errno == EINTR);
    if (ready <= 0) return ready;
    if (fds[1].revents || (fds[0].revents & (POLLHUP | POLLNVAL))) return -1;
    /* POLLERR may be ENOBUFS, which the receiver handles with a full refresh. */
    return (fds[0].revents & (POLLIN | POLLERR)) ? 1 : -1;
}

int bpf2socks_route_open(uint32_t groups) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) return -1;
    struct sockaddr_nl local = {.nl_family = AF_NETLINK, .nl_groups = groups};
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

int bpf2socks_route_resubscribe(int *fd, int stop_fd, uint32_t groups, int *delay_ms) {
    close(*fd);
    *fd = -1;
    do {
        if (bpf2socks_netlink_wait(-1, stop_fd, *delay_ms) < 0) return -1;
        if (*delay_ms < 32000) *delay_ms *= 2;
        *fd = bpf2socks_route_open(groups);
    } while (*fd < 0);
    return 0;
}

static int read_dump(int fd, int stop_fd, bpf2socks_route_visitor collect, void *context) {
    _Alignas(struct nlmsghdr) unsigned char buf[16384];
    int64_t deadline = asterisk_netlink_now_ms() + 2000;
    for (;;) {
        int remaining = asterisk_netlink_receive(fd, stop_fd, deadline, buf, sizeof(buf));
        if (remaining < 0) return -1;
        for (struct nlmsghdr *h = (void *)buf; remaining > 0; h = NLMSG_NEXT(h, remaining)) {
            if (h->nlmsg_type == NLMSG_DONE) return 0;
            if (h->nlmsg_type == NLMSG_ERROR) {
                int error = ((struct nlmsgerr *)NLMSG_DATA(h))->error;
                errno = error < 0 && error >= -4095 ? -error : EPROTO;
                return -1;
            }
            if (collect(h, context) < 0) return -1;
        }
    }
}

int bpf2socks_route_dump(int stop_fd, struct nlmsghdr *request, bpf2socks_route_visitor collect, void *context) {
    int fd = bpf2socks_route_open(0U);
    if (fd < 0) return -1;
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    request->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    request->nlmsg_seq = 1U;
    int result = -1;
    if (sendto(fd, request, request->nlmsg_len, 0, (struct sockaddr *)&kernel, sizeof(kernel)) >= 0)
        result = read_dump(fd, stop_fd, collect, context);
    int saved = errno;
    close(fd);
    errno = saved;
    return result;
}
