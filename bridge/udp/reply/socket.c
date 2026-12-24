// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "bridge/udp/reply/socket.h"
#include "bridge/udp/packet.h"
#include "bridge/udp/reply/binding.h"
#include "bridge/udp/session.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

uint32_t bpf2socks_udp_checksum_add_bytes(uint32_t sum, const void *data, size_t len) {
    const uint8_t *ptr = data;
    while (len > 1U) {
        sum += ((uint32_t)ptr[0] << 8) | ptr[1];
        ptr += 2;
        len -= 2U;
    }
    if (len == 1U) {
        sum += (uint32_t)ptr[0] << 8;
    }
    return sum;
}

uint16_t bpf2socks_udp_checksum_fold(uint32_t sum) {
    while ((sum >> 16U) != 0U) {
        sum = (sum & 0xffffU) + (sum >> 16U);
    }
    return (uint16_t)~sum;
}

static uint16_t udp_ipv4_checksum(
    uint32_t source_addr,
    uint32_t destination_addr,
    const struct bpf2socks_udp_header *udp,
    const uint8_t *payload,
    size_t payload_len) {
    struct {
        uint32_t source_addr;
        uint32_t destination_addr;
        uint8_t zero;
        uint8_t protocol;
        uint16_t length;
    } pseudo;
    pseudo.source_addr = source_addr;
    pseudo.destination_addr = destination_addr;
    pseudo.zero = 0;
    pseudo.protocol = IPPROTO_UDP;
    pseudo.length = udp->len;

    uint32_t sum = 0;
    sum = bpf2socks_udp_checksum_add_bytes(sum, &pseudo, sizeof(pseudo));
    sum = bpf2socks_udp_checksum_add_bytes(sum, udp, sizeof(*udp));
    sum = bpf2socks_udp_checksum_add_bytes(sum, payload, payload_len);
    uint16_t result = bpf2socks_udp_checksum_fold(sum);
    return result == 0U ? 0xffffU : result;
}

static uint16_t udp_ipv6_checksum(
    const uint8_t source_addr[16],
    const uint8_t destination_addr[16],
    const struct bpf2socks_udp_header *udp,
    const uint8_t *payload,
    size_t payload_len) {
    struct {
        uint8_t source_addr[16];
        uint8_t destination_addr[16];
        uint32_t length;
        uint8_t zero[3];
        uint8_t next_header;
    } pseudo;
    memcpy(pseudo.source_addr, source_addr, 16);
    memcpy(pseudo.destination_addr, destination_addr, 16);
    pseudo.length = htonl((uint32_t)(sizeof(*udp) + payload_len));
    memset(pseudo.zero, 0, sizeof(pseudo.zero));
    pseudo.next_header = IPPROTO_UDP;

    uint32_t sum = 0;
    sum = bpf2socks_udp_checksum_add_bytes(sum, &pseudo, sizeof(pseudo));
    sum = bpf2socks_udp_checksum_add_bytes(sum, udp, sizeof(*udp));
    sum = bpf2socks_udp_checksum_add_bytes(sum, payload, payload_len);
    uint16_t result = bpf2socks_udp_checksum_fold(sum);
    return result == 0U ? 0xffffU : result;
}

int bpf2socks_udp_raw_send4(
    int fd,
    const struct bpf2socks_udp_client_session *session,
    const struct bpf2socks_udp_reply_binding *binding,
    const uint8_t *payload,
    size_t payload_len) {
    if (session == NULL || binding == NULL ||
        session->client_addr.ss_family != AF_INET ||
        binding->original_dst.family != AF_INET) {
        errno = EAFNOSUPPORT;
        return -1;
    }
    const size_t udp_len = sizeof(struct bpf2socks_udp_header) + payload_len;
    const size_t ip_len = sizeof(struct iphdr) + udp_len;
    if (ip_len > UINT16_MAX || payload_len > BPF2SOCKS_UDP_BUFFER_SIZE) {
        errno = EMSGSIZE;
        return -1;
    }

    uint8_t packet[sizeof(struct iphdr) + sizeof(struct bpf2socks_udp_header) + BPF2SOCKS_UDP_BUFFER_SIZE];
    memset(packet, 0, sizeof(struct iphdr) + sizeof(struct bpf2socks_udp_header));
    struct iphdr *ip = (struct iphdr *)packet;
    struct bpf2socks_udp_header *udp = (struct bpf2socks_udp_header *)(packet + sizeof(*ip));
    uint8_t *body = packet + sizeof(*ip) + sizeof(*udp);
    memcpy(body, payload, payload_len);

    const struct sockaddr_in *client = (const struct sockaddr_in *)&session->client_addr;
    uint32_t source_addr = 0;
    memcpy(&source_addr, binding->original_dst.addr, sizeof(source_addr));

    ip->version = 4;
    ip->ihl = sizeof(*ip) / 4U;
    ip->ttl = 64;
    ip->protocol = IPPROTO_UDP;
    ip->tot_len = htons((uint16_t)ip_len);
    ip->id = htons((uint16_t)time(NULL));
    ip->saddr = source_addr;
    ip->daddr = client->sin_addr.s_addr;
    ip->check = htons(bpf2socks_udp_checksum_fold(bpf2socks_udp_checksum_add_bytes(0, ip, sizeof(*ip))));

    udp->source = htons(binding->original_dst.port);
    udp->dest = client->sin_port;
    udp->len = htons((uint16_t)udp_len);
    udp->check = 0;
    udp->check = htons(udp_ipv4_checksum(ip->saddr, ip->daddr, udp, body, payload_len));

    ssize_t sent = sendto(fd, packet, ip_len, 0, (const struct sockaddr *)client, sizeof(*client));
    if (sent == (ssize_t)ip_len) return 0;
    if (sent >= 0) errno = EIO;
    return -1;
}

int bpf2socks_udp_raw_send6(
    int fd,
    const struct bpf2socks_udp_client_session *session,
    const struct bpf2socks_udp_reply_binding *binding,
    const uint8_t *payload,
    size_t payload_len) {
    if (session == NULL || binding == NULL ||
        session->client_addr.ss_family != AF_INET6 ||
        binding->original_dst.family != AF_INET6) {
        errno = EAFNOSUPPORT;
        return -1;
    }
    const size_t udp_len = sizeof(struct bpf2socks_udp_header) + payload_len;
    const size_t ip_len = sizeof(struct ipv6hdr) + udp_len;
    if (udp_len > UINT16_MAX || payload_len > BPF2SOCKS_UDP_BUFFER_SIZE) {
        errno = EMSGSIZE;
        return -1;
    }

    uint8_t packet[sizeof(struct ipv6hdr) + sizeof(struct bpf2socks_udp_header) + BPF2SOCKS_UDP_BUFFER_SIZE];
    memset(packet, 0, sizeof(struct ipv6hdr) + sizeof(struct bpf2socks_udp_header));
    struct ipv6hdr *ip = (struct ipv6hdr *)packet;
    struct bpf2socks_udp_header *udp = (struct bpf2socks_udp_header *)(packet + sizeof(*ip));
    uint8_t *body = packet + sizeof(*ip) + sizeof(*udp);
    memcpy(body, payload, payload_len);

    const struct sockaddr_in6 *client = (const struct sockaddr_in6 *)&session->client_addr;
    ip->version = 6;
    ip->payload_len = htons((uint16_t)udp_len);
    ip->nexthdr = IPPROTO_UDP;
    ip->hop_limit = 64;
    memcpy(&ip->saddr, binding->original_dst.addr, 16);
    memcpy(&ip->daddr, &client->sin6_addr, 16);

    udp->source = htons(binding->original_dst.port);
    udp->dest = client->sin6_port;
    udp->len = htons((uint16_t)udp_len);
    udp->check = 0;
    udp->check = htons(udp_ipv6_checksum(binding->original_dst.addr, client->sin6_addr.s6_addr, udp, body, payload_len));

    struct sockaddr_in6 destination = *client;
    // The socket uses IPPROTO_RAW; the UDP protocol is in the IPv6 header.
    destination.sin6_port = 0;
    ssize_t sent = sendto(fd, packet, ip_len, 0, (const struct sockaddr *)&destination, sizeof(destination));
    if (sent == (ssize_t)ip_len) return 0;
    if (sent >= 0) errno = EIO;
    return -1;
}

int bpf2socks_udp_raw_reply_socket_create4(void) {
    int fd = socket(AF_INET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_RAW);
    if (fd < 0) return -1;

    int one = 1;
    (void)setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one));
    (void)setsockopt(fd, IPPROTO_IP, IP_TRANSPARENT, &one, sizeof(one));
    return fd;
}

int bpf2socks_udp_raw_reply_socket_create6(void) {
    int fd = socket(AF_INET6, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_RAW);
    if (fd < 0) return -1;

    int one = 1;
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_HDRINCL, &one, sizeof(one));
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_TRANSPARENT, &one, sizeof(one));
    return fd;
}

static int create_udp4_client_reply_socket(const struct bpf2socks_sockaddr *original, bool *raw_socket) {
    if (original == NULL || original->family != AF_INET) {
        errno = EAFNOSUPPORT;
        return -1;
    }
    if (raw_socket != NULL) *raw_socket = false;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (setsockopt(fd, IPPROTO_IP, IP_TRANSPARENT, &one, sizeof(one)) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    (void)setsockopt(fd, IPPROTO_IP, IP_FREEBIND, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(original->port);
    memcpy(&addr.sin_addr, original->addr, 4);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int saved = errno;
        close(fd);
        fd = bpf2socks_udp_raw_reply_socket_create4();
        if (fd >= 0) {
            if (raw_socket != NULL) *raw_socket = true;
            return fd;
        }
        errno = saved;
        return -1;
    }
    return fd;
}

static int create_udp6_client_reply_socket(const struct bpf2socks_sockaddr *original, bool *raw_socket) {
    if (original == NULL || original->family != AF_INET6) {
        errno = EAFNOSUPPORT;
        return -1;
    }
    if (raw_socket != NULL) *raw_socket = false;
    int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (setsockopt(fd, IPPROTO_IPV6, IPV6_TRANSPARENT, &one, sizeof(one)) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_FREEBIND, &one, sizeof(one));

    struct sockaddr_in6 addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(original->port);
    memcpy(&addr.sin6_addr, original->addr, 16);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int saved = errno;
        close(fd);
        fd = bpf2socks_udp_raw_reply_socket_create6();
        if (fd >= 0) {
            if (raw_socket != NULL) *raw_socket = true;
            return fd;
        }
        errno = saved;
        return -1;
    }
    return fd;
}

int bpf2socks_udp_reply_socket_create(const struct bpf2socks_sockaddr *original, bool *raw_socket) {
    if (original == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (original->family == AF_INET) return create_udp4_client_reply_socket(original, raw_socket);
    if (original->family == AF_INET6) return create_udp6_client_reply_socket(original, raw_socket);
    errno = EAFNOSUPPORT;
    return -1;
}
