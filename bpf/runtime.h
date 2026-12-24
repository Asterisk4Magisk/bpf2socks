// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BPF_RUNTIME_H
#define BPF2SOCKS_BPF_RUNTIME_H

#include "bpf2socks.h"

#include <stdbool.h>
#include <stddef.h>

struct bpf2socks_interface_runtime;
struct bpf2socks_network_runtime;

#define BPF2SOCKS_CGROUP_HOOK_COUNT 6U
#define BPF2SOCKS_PROBE_MAP_ENTRIES 16U

struct bpf2socks_bpf_runtime {
    int cgroup_fd;
    int uid_map_fd;
    int proxy_cidr4_map_fd;
    int bypass_private_cidr4_map_fd;
    int local_interface_cidr4_map_fd;
    int direct_cidr4_map_fd;
    int proxy_cidr6_map_fd;
    int bypass_private_cidr6_map_fd;
    int local_interface_cidr6_map_fd;
    int direct_cidr6_map_fd;
    int ignored_ifindex_map_fd;
    int ignored_route_cidr4_map_fd;
    int ignored_route_cidr6_map_fd;
    int token_map_fd;
    int udp_peer_map_fd;
    int tcp_peer_map_fd;
    int default_network_map_fd;
    int tc_runtime_control_map_fd;
    int tc_original_to_token_map_fd;
    int tc_token_to_original_map_fd;
    int tc_scratch_map_fd;
    int tc_fragment_map_fd;
    int udp6_recovery_map_fd;
    int udp6_record_prog_fd;
    int udp6_recover_prog_fd;
    bool udp6_recovery_attached;
    bool udp6_recovery_qdisc_created;
    int reuseport_tcp4_map_fd;
    int reuseport_udp4_map_fd;
    int reuseport_tcp6_map_fd;
    int reuseport_udp6_map_fd;
    int tc_ingress_prog_fd;
    int tc_egress_prog_fd;
    int reuseport_prog_fd;
    int cgroup_prog_fds[BPF2SOCKS_CGROUP_HOOK_COUNT];
    size_t attached_count;
    int udp4_getpeername_prog_fd;
    int udp6_getpeername_prog_fd;
    struct bpf2socks_interface_runtime *interfaces;
    struct bpf2socks_network_runtime *networks;
};

int bpf2socks_bpf_runtime_probe(
    const struct bpf2socks_runtime_config *config,
    char *message,
    size_t message_size);
int bpf2socks_bpf_runtime_start(
    const struct bpf2socks_runtime_config *config,
    struct bpf2socks_bpf_runtime *runtime);
int bpf2socks_bpf_runtime_stop(struct bpf2socks_bpf_runtime *runtime);

#endif
