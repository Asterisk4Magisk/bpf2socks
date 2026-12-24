// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BPF_POLICY_NETLINK_H
#define BPF2SOCKS_BPF_POLICY_NETLINK_H

#include <stdint.h>

struct nlmsghdr;
typedef int (*bpf2socks_route_visitor)(const struct nlmsghdr *msg, void *context);
int bpf2socks_route_dump(int stop_fd, struct nlmsghdr *request, bpf2socks_route_visitor collect, void *context);


int bpf2socks_route_open(uint32_t groups);
/* Back off on repeated failures. Stop interrupts both the delay and the retry loop. */
int bpf2socks_route_resubscribe(int *fd, int stop_fd, uint32_t groups, int *delay_ms);

/* Netlink data or overflow: 1, timeout: 0, stop or terminal error: -1. */
int bpf2socks_netlink_wait(int fd, int stop_fd, int timeout_ms);

#endif
