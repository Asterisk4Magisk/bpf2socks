// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "bridge/protocol/datagram.h"
#include "bridge/protocol/socks5.h"
#include "core/flow_metadata.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>

#define BPF2SOCKS_SOCKS5_UDP_HEADER_CAP 22U

static int socks5_sendmmsg(
    bpf2socks_send_fn send_batch, int udp_fd,
    const struct sockaddr *relay_addr,
    socklen_t relay_addr_len,
    const struct bpf2socks_udp_tx_msg *messages,
    unsigned int count) {
    if (udp_fd < 0 || messages == NULL || count == 0U) return -1;

    struct mmsghdr vec[count];
    struct iovec iov[count * 2U];
    uint8_t headers[count][BPF2SOCKS_SOCKS5_UDP_HEADER_CAP];
    memset(vec, 0, sizeof(vec));
    for (unsigned int i = 0; i < count; ++i) {
        if (messages[i].payload == NULL) {
            errno = EINVAL;
            return -1;
        }
        size_t header_len = 0;
        headers[i][header_len++] = 0x00;
        headers[i][header_len++] = 0x00;
        headers[i][header_len++] = 0x00;
        size_t addr_len = bpf2socks_socks5_write_addr(
            headers[i] + header_len,
            sizeof(headers[i]) - header_len,
            &messages[i].addr);
        if (addr_len == 0U) {
            errno = EAFNOSUPPORT;
            return -1;
        }
        header_len += addr_len;

        iov[i * 2U].iov_base = headers[i];
        iov[i * 2U].iov_len = header_len;
        iov[i * 2U + 1U].iov_base = messages[i].payload;
        iov[i * 2U + 1U].iov_len = messages[i].payload_len;

        vec[i].msg_hdr.msg_name = (void *)relay_addr;
        vec[i].msg_hdr.msg_namelen = relay_addr != NULL ? relay_addr_len : 0U;
        vec[i].msg_hdr.msg_iov = &iov[i * 2U];
        vec[i].msg_hdr.msg_iovlen = 2U;
    }

    return send_batch(udp_fd, vec, count, 0);
}

/* Returns 0, or the errno-style reason the SOCKS5 UDP datagram is unusable. */
static int parse_socks5_udp_datagram(uint8_t *packet, size_t len, struct bpf2socks_udp_rx_msg *message) {
    if (len < 4U || packet[0] != 0x00 || packet[1] != 0x00 || packet[2] != 0x00) return EPROTO;
    size_t pos = 3U;
    if (packet[pos] == 0x01) {
        if (len < pos + 1U + 4U + 2U) return EPROTO;
        message->addr.family = AF_INET;
        ++pos;
        memcpy(message->addr.addr, packet + pos, 4);
        pos += 4U;
    } else if (packet[pos] == 0x04) {
        if (len < pos + 1U + 16U + 2U) return EPROTO;
        message->addr.family = AF_INET6;
        ++pos;
        memcpy(message->addr.addr, packet + pos, 16);
        pos += 16U;
    } else if (packet[pos] == 0x03) {
        /*
         * A server that maps a reply back to a domain destination names the
         * domain, not the peer. Keep only the port (AF_UNSPEC); the caller
         * matches it to a binding it already has.
         */
        ++pos;
        if (len < pos + 1U || len < pos + 1U + packet[pos] + 2U) return EPROTO;
        message->addr.family = AF_UNSPEC;
        pos += 1U + packet[pos];
    } else {
        return EAFNOSUPPORT;
    }
    message->addr.port = ((uint16_t)packet[pos] << 8) | packet[pos + 1U];
    pos += 2U;
    message->payload = packet + pos;
    message->payload_len = len - pos;
    return 0;
}

int bpf2socks_bridge_udp_sendmmsg(bpf2socks_send_fn send_batch, int fd, const struct sockaddr *relay, socklen_t relay_len,
    const struct bpf2socks_udp_tx_msg *messages, unsigned int count, const char *token) {
    if (!token[0]) return socks5_sendmmsg(send_batch, fd, relay, relay_len, messages, count);
    if (!count) {
        errno = EINVAL;
        return -1;
    }
    struct mmsghdr vec[count];
    struct iovec iov[count * 2];
    uint8_t headers[count][FLOW_METADATA_MAX_HEADER];
    memset(vec, 0, sizeof(vec));
    for (unsigned int i = 0; i < count; ++i) {
        struct sockaddr_storage destination;
        if (bpf2socks_flow_sockaddr(&messages[i].addr, &destination)) return -1;
        size_t n =
            flow_metadata_encode(headers[i], sizeof(headers[i]), (const void *)&messages[i].source,
                (const void *)&destination, 1, messages[i].owner_uid, token);
        if (!n) {
            errno = EINVAL;
            return -1;
        }
        iov[2 * i] = (struct iovec){headers[i], n};
        iov[2 * i + 1] = (struct iovec){messages[i].payload, messages[i].payload_len};
        vec[i].msg_hdr = (struct msghdr){.msg_name = (void *)relay,
            .msg_namelen = relay ? relay_len : 0,
            .msg_iov = &iov[2 * i],
            .msg_iovlen = 2};
    }
    return send_batch(fd, vec, count, MSG_NOSIGNAL);
}

void bpf2socks_udp_decode(struct bpf2socks_udp_rx_msg *m, uint8_t *packet, size_t len, const char *token) {
    memset(m, 0, sizeof(*m));
    if (!token[0]) {
        m->error = parse_socks5_udp_datagram(packet, len, m);
        return;
    }
    struct sockaddr_storage source, destination;
    size_t n = flow_metadata_decode(packet, len, &source, &destination, token);
    if (!n) {
        m->error = EPROTO;
        return;
    }
    m->addr.family = source.ss_family;
    if (source.ss_family == AF_INET) {
        struct sockaddr_in *v = (void *)&source;
        m->addr.port = ntohs(v->sin_port);
        memcpy(m->addr.addr, &v->sin_addr, 4);
    } else {
        struct sockaddr_in6 *v = (void *)&source;
        m->addr.port = ntohs(v->sin6_port);
        memcpy(m->addr.addr, &v->sin6_addr, 16);
    }
    m->payload = packet + n;
    m->payload_len = len - n;
}

int bpf2socks_bridge_udp_recvmmsg(int fd, struct bpf2socks_udp_rx_msg *messages, unsigned int count,
    struct mmsghdr *vec, const char *token) {
    if (fd < 0 || !messages || !count || !vec || !token) {
        errno = EINVAL;
        return -1;
    }
    int received = recvmmsg(fd, vec, count, MSG_DONTWAIT, NULL);
    for (int i = 0; i < received; ++i) {
        struct bpf2socks_udp_rx_msg *m = &messages[i];
        const struct iovec *iov = vec[i].msg_hdr.msg_iov;
        uint8_t *packet = iov->iov_base;
        if ((vec[i].msg_hdr.msg_flags & MSG_TRUNC) || vec[i].msg_len > iov->iov_len) {
            *m = (struct bpf2socks_udp_rx_msg){.error = EMSGSIZE};
            continue;
        }
        bpf2socks_udp_decode(m, packet, vec[i].msg_len, token);
    }
    return received;
}
