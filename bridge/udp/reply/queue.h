// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BRIDGE_UDP_REPLY_QUEUE_H
#define BPF2SOCKS_BRIDGE_UDP_REPLY_QUEUE_H

#include <stdbool.h>
#include <stddef.h>

enum bpf2socks_udp_downlink_send_result {
    BPF2SOCKS_UDP_DOWNLINK_SEND_COMPLETE,
    BPF2SOCKS_UDP_DOWNLINK_SEND_RETRY,
    BPF2SOCKS_UDP_DOWNLINK_SEND_OVERSIZED,
    BPF2SOCKS_UDP_DOWNLINK_SEND_FATAL,
};

struct bpf2socks_udp_downlink_queue_node {
    struct bpf2socks_udp_downlink_queue_node *next;
};

struct bpf2socks_udp_downlink_queue {
    struct bpf2socks_udp_downlink_queue_node *head;
    struct bpf2socks_udp_downlink_queue_node *tail;
};

enum bpf2socks_udp_downlink_send_result bpf2socks_udp_downlink_classify_send_result(
    int sent,
    unsigned int requested,
    int send_errno);
void bpf2socks_udp_downlink_queue_init(struct bpf2socks_udp_downlink_queue *queue);
void bpf2socks_udp_downlink_queue_push(
    struct bpf2socks_udp_downlink_queue *queue,
    struct bpf2socks_udp_downlink_queue_node *node);
struct bpf2socks_udp_downlink_queue_node *bpf2socks_udp_downlink_queue_pop(
    struct bpf2socks_udp_downlink_queue *queue);

#endif
