// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "fastpath/plan.h"
#include "bridge/udp/session.h"
#include "core/log.h"
#include "core/socket_util.h"
#include "core/token.h"
#include "fastpath/maps.h"
#include "fastpath/udp.h"
#include "fastpath/uring/uring.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>

/* Exercise the exact segmentation cmsg. A successful setsockopt alone
 * cannot establish that both local delivery and GRO preserve boundaries. */
static bool test_segments(int tx, int rx, int family, bool pktinfo, bool gro) {
    uint8_t data[2][128] = {{1}, {2}}, result[sizeof(data)];
    struct iovec iov = {data, sizeof(data)};
    _Alignas(struct cmsghdr) char control[CMSG_SPACE(sizeof(struct in6_pktinfo)) +
        CMSG_SPACE(sizeof(uint16_t))] = {0};
    size_t used = 0;
    if (pktinfo) {
        struct cmsghdr *c = (void *)control;
        if (family == AF_INET) {
            struct in_pktinfo info = {.ipi_spec_dst.s_addr = htonl(INADDR_LOOPBACK)};
            *c = (struct cmsghdr){.cmsg_level = IPPROTO_IP, .cmsg_type = IP_PKTINFO,
                .cmsg_len = CMSG_LEN(sizeof(info))};
            memcpy(CMSG_DATA(c), &info, sizeof(info));
            used = CMSG_SPACE(sizeof(info));
        } else {
            struct in6_pktinfo info = {.ipi6_addr = IN6ADDR_LOOPBACK_INIT};
            *c = (struct cmsghdr){.cmsg_level = IPPROTO_IPV6, .cmsg_type = IPV6_PKTINFO,
                .cmsg_len = CMSG_LEN(sizeof(info))};
            memcpy(CMSG_DATA(c), &info, sizeof(info));
            used = CMSG_SPACE(sizeof(info));
        }
    }
    struct cmsghdr *segment = (void *)(control + used);
    uint16_t length = sizeof(data[0]);
    *segment = (struct cmsghdr){.cmsg_level = IPPROTO_UDP, .cmsg_type = UDP_SEGMENT,
        .cmsg_len = CMSG_LEN(sizeof(length))};
    memcpy(CMSG_DATA(segment), &length, sizeof(length));
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control,
        .msg_controllen = used + CMSG_SPACE(sizeof(length))};
    if (sendmsg(tx, &msg, MSG_NOSIGNAL) != sizeof(data)) return false;
    if (gro) {
        iov.iov_base = result;
        msg.msg_controllen = sizeof(control);
        return recvmsg(rx, &msg, MSG_DONTWAIT) == sizeof(data) &&
            bpf2socks_gro_segment(&msg) == length && !memcmp(data, result, sizeof(data));
    }
    for (unsigned int i = 0; i < 2; ++i) {
        if (recv(rx, result, sizeof(result), MSG_DONTWAIT) != length ||
            memcmp(result, data[i], length)) return false;
    }
    return true;
}

static void select_udp(int family, bool want_gso, bool want_gro, bpf2socks_send_fn *send_fn, bool *gro) {
    *send_fn = bpf2socks_plain_send;
    *gro = false;
    if (!want_gso && !want_gro) return;
    int tx = socket(family, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    int rx = socket(family, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    struct sockaddr_storage address = {0};
    struct sockaddr *addr = (void *)&address;
    socklen_t len;
    if (family == AF_INET) {
        struct sockaddr_in *v4 = (void *)addr;
        v4->sin_family = AF_INET;
        v4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        len = sizeof(*v4);
    } else {
        struct sockaddr_in6 *v6 = (void *)addr;
        v6->sin6_family = AF_INET6;
        v6->sin6_addr = in6addr_loopback;
        len = sizeof(*v6);
    }
    if (tx >= 0 && rx >= 0 && !bind(rx, addr, len) && !getsockname(rx, addr, &len) &&
        !connect(tx, addr, len) && test_segments(tx, rx, family, false, false)) {
        if (want_gso && test_segments(tx, rx, family, true, false)) *send_fn = bpf2socks_gso_send;
        int on = 1;
        if (want_gro && !setsockopt(rx, IPPROTO_UDP, UDP_GRO, &on, sizeof(on))) {
            *gro = test_segments(tx, rx, family, false, true);
        }
    }
    if (rx >= 0) close(rx);
    if (tx >= 0) close(tx);
}

static bool kernel_at_least_6_12(void) {
    struct utsname name;
    unsigned int major, minor;
    return uname(&name) == 0 && sscanf(name.release, "%u.%u", &major, &minor) == 2 &&
        (major > 6 || (major == 6 && minor >= 12));
}

void bpf2socks_fastpath_select(struct bpf2socks_runtime_config *config) {
    struct bpf2socks_fastpath *plan = &config->fastpath;
    plan->take_tcp = bpf2socks_select_tcp_take();
    plan->uring = kernel_at_least_6_12() && bpf2socks_uring_probe(config);
    /* Multishot recv cannot supply the control messages needed to split GRO. */
    bool can_batch = config->udp_batch_size >= BPF2SOCKS_GSO_MIN;
    select_udp(AF_INET, can_batch, !plan->uring, &plan->send4, &plan->gro4);
    select_udp(AF_INET6, can_batch, !plan->uring, &plan->send6, &plan->gro6);
    bpf2socks_log("fastpath: tcp_take=%s gso4=%d gso6=%d gro4=%d gro6=%d uring=%d",
        plan->take_tcp == bpf2socks_token_take ? "split" : "atomic",
        plan->send4 == bpf2socks_gso_send, plan->send6 == bpf2socks_gso_send,
        plan->gro4, plan->gro6, plan->uring);
}

void bpf2socks_udp_select_session(const struct bpf2socks_fastpath *plan,
    struct bpf2socks_udp_client_session *session) {
    session->send_relay = session->send_client = bpf2socks_plain_send;
    if (!bpf2socks_sockaddr_is_loopback(&session->client_addr)) return;
    session->send_client = session->client_addr.ss_family == AF_INET6 ? plan->send6 : plan->send4;
    if (!session->relay_connected || !bpf2socks_sockaddr_is_loopback(&session->relay_addr)) return;
    bool v6 = session->relay_addr.ss_family == AF_INET6;
    session->ring_relay = plan->uring;
    session->send_relay = v6 ? plan->send6 : plan->send4;
    if (v6 ? plan->gro6 : plan->gro4) {
        int on = 1;
        session->gro = setsockopt(session->udp_fd, IPPROTO_UDP, UDP_GRO, &on, sizeof(on)) == 0;
    }
}
