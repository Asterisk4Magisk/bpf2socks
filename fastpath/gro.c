// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "fastpath/udp.h"
#include "bridge/internal.h"
#include "bridge/protocol/datagram.h"
#include "bridge/udp/packet.h"
#include "bridge/udp/relay.h"
#include "bridge/udp/session.h"
#include "bridge/udp/state.h"

#include <errno.h>
#include <netinet/in.h>
#include <string.h>

/* 0 is an ordinary datagram. Never interpret missing control data as one
 * authenticated record when the kernel reports truncation. */
int bpf2socks_gro_segment(struct msghdr *msg) {
    if (msg->msg_flags & (MSG_TRUNC | MSG_CTRUNC)) return -1;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c)) {
        if (c->cmsg_level != IPPROTO_UDP || c->cmsg_type != UDP_GRO) continue;
        int size;
        if (c->cmsg_len != CMSG_LEN(sizeof(size))) return -1;
        memcpy(&size, CMSG_DATA(c), sizeof(size));
        return size > 0 && size <= UINT16_MAX ? size : -1;
    }
    return 0;
}

int bpf2socks_gro_receive(struct bpf2socks_udp_state *state, struct bpf2socks_bridge_worker *worker,
    struct bpf2socks_udp_client_session *session, unsigned int count) {
    struct mmsghdr *slots = state->gro_slots;
    int received = recvmmsg(session->udp_fd, slots, count, MSG_DONTWAIT, NULL);
    if (received < 0) return bpf2socks_udp_receive_error(worker, errno);

    struct bpf2socks_udp_rx_msg messages[BPF2SOCKS_UDP_MAX_BATCH];
    unsigned int n = 0;
    for (int i = 0; i < received; ++i) {
        struct msghdr *msg = &slots[i].msg_hdr;
        int segment = bpf2socks_gro_segment(msg);
        msg->msg_controllen = CMSG_SPACE(sizeof(int));
        size_t left = slots[i].msg_len;
        if (segment < 0 || left > msg->msg_iov->iov_len ||
            (segment && left > (size_t)segment * BPF2SOCKS_GRO_SEGMENTS)) {
            ++worker->udp_stats.udp_drops_oversized;
            continue;
        }
        uint8_t *packet = msg->msg_iov->iov_base;
        do {
            size_t len = segment && (size_t)segment < left ? (size_t)segment : left;
            bpf2socks_udp_decode(&messages[n++], packet, len, worker->config->flow_metadata_token);
            if (n == state->batch_size) {
                if (bpf2socks_udp_forward_replies(state, worker, session, messages, n) < 0) {
                    /* recvmmsg also changed the lengths of the unprocessed slots. */
                    for (int j = i + 1; j < received; ++j)
                        slots[j].msg_hdr.msg_controllen = CMSG_SPACE(sizeof(int));
                    return -1;
                }
                n = 0;
            }
            packet += len;
            left -= len;
        } while (left);
    }
    return n ? bpf2socks_udp_forward_replies(state, worker, session, messages, n) : 0;
}
