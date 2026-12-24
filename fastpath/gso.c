// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "fastpath/udp.h"
#include "bridge/udp/packet.h"

#include <errno.h>
#include <netinet/in.h>
#include <string.h>

#define UDP_MAX_PAYLOAD 65507U
#define CONTROL_SIZE (CMSG_SPACE(sizeof(struct in6_pktinfo)) + CMSG_SPACE(sizeof(uint16_t)))

/* A relay record uses [encoded header, payload]. A client record uses one
 * payload plus pktinfo. Both producers build contiguous iovecs for one fd,
 * one session and one outer destination. Keep each encoded header intact. */
static bool matches(const struct msghdr *first, const struct msghdr *next, unsigned int offset) {
    size_t n = first->msg_iovlen;
    if (next->msg_iovlen != n || next->msg_iov != first->msg_iov + offset * n ||
        first->msg_iov[n - 1].iov_len != next->msg_iov[n - 1].iov_len) return false;
    if (n == 2) {
        return first->msg_iov[0].iov_len == next->msg_iov[0].iov_len &&
            !memcmp(first->msg_iov[0].iov_base, next->msg_iov[0].iov_base, first->msg_iov[0].iov_len);
    }
    return first->msg_controllen == next->msg_controllen &&
        !memcmp(first->msg_control, next->msg_control, first->msg_controllen);
}

static unsigned int group(struct mmsghdr *vec, unsigned int count, struct msghdr *out, char *control) {
    if (count < BPF2SOCKS_GSO_MIN) return 1;
    const struct msghdr *first = &vec->msg_hdr;
    size_t size = first->msg_iov[0].iov_len;
    if (first->msg_iovlen == 2) {
        size += first->msg_iov[1].iov_len;
    } else if (first->msg_iovlen != 1 || !first->msg_controllen) {
        return 1;
    }
    if (first->msg_controllen > CMSG_SPACE(sizeof(struct in6_pktinfo))) return 1;
    if (!size || size > UDP_MAX_PAYLOAD / BPF2SOCKS_GSO_MIN) return 1;
    unsigned int n = 1;
    while (n < count && (n + 1) * size <= UDP_MAX_PAYLOAD && matches(first, &vec[n].msg_hdr, n)) ++n;
    if (n < BPF2SOCKS_GSO_MIN) return 1;

    if (first->msg_controllen) memcpy(control, first->msg_control, first->msg_controllen);
    struct cmsghdr *segment = (void *)(control + first->msg_controllen);
    memset(segment, 0, CMSG_SPACE(sizeof(uint16_t)));
    segment->cmsg_level = IPPROTO_UDP;
    segment->cmsg_type = UDP_SEGMENT;
    segment->cmsg_len = CMSG_LEN(sizeof(uint16_t));
    uint16_t length = (uint16_t)size;
    memcpy(CMSG_DATA(segment), &length, sizeof(length));
    out->msg_control = control;
    out->msg_controllen += CMSG_SPACE(sizeof(length));
    out->msg_iovlen *= n;
    return n;
}

int bpf2socks_plain_send(int fd, struct mmsghdr *vec, unsigned int count, int flags) {
    return sendmmsg(fd, vec, count, flags);
}

int bpf2socks_gso_send(int fd, struct mmsghdr *vec, unsigned int count, int flags) {
    if (count < BPF2SOCKS_GSO_MIN || count > BPF2SOCKS_UDP_MAX_BATCH)
        return sendmmsg(fd, vec, count, flags);

    struct mmsghdr packed[BPF2SOCKS_UDP_MAX_BATCH];
    _Alignas(struct cmsghdr) char control[BPF2SOCKS_UDP_MAX_BATCH / BPF2SOCKS_GSO_MIN][CONTROL_SIZE];
    unsigned int end[BPF2SOCKS_UDP_MAX_BATCH];
    unsigned int slots = 0, groups = 0;
    for (unsigned int i = 0; i < count;) {
        packed[slots] = vec[i];
        unsigned int n = group(vec + i, count - i, &packed[slots].msg_hdr, control[groups]);
        if (n > 1) ++groups;
        i += n;
        end[slots++] = i;
    }

    int sent = sendmmsg(fd, packed, slots, flags);
    /* A positive result counts *vectors*. Never retransmit a successful prefix.
     * A route may reject the aggregate even though individual packets fit. */
    if (sent > 0) return (int)end[sent - 1];
    if (sent < 0 && end[0] > 1 &&
        (errno == EMSGSIZE || errno == EINVAL || errno == EIO || errno == EOPNOTSUPP)) {
        return sendmmsg(fd, vec, count, flags);
    }
    return sent;
}
