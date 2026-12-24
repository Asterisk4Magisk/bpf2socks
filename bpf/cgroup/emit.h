// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_BPF_CGROUP_EMIT_H
#define BPF2SOCKS_BPF_CGROUP_EMIT_H

#include "bpf/cgroup/builder.h"
#include "bpf/runtime.h"

void bpf2socks_cgroup_self_bypass_policy(
    struct bpf_builder *builder,
    const struct bpf2socks_policy_config *policy,
    size_t *bypass_jumps,
    size_t *bypass_jump_count);
void bpf2socks_cgroup_socket_shape_bypass(
    struct bpf_builder *builder,
    enum bpf_attach_type attach_type,
    int default_network_map_fd,
    size_t *bypass_jumps,
    size_t *bypass_jump_count);
void bpf2socks_cgroup_uid_policy(
    struct bpf_builder *builder,
    const struct bpf2socks_policy_config *policy,
    uint32_t mode,
    int uid_map_fd,
    size_t *bypass_jumps,
    size_t *bypass_jump_count,
    size_t *drop_jumps,
    size_t *drop_jump_count);
void bpf2socks_cgroup_dns_forced_bypass(
    struct bpf_builder *builder,
    const struct bpf2socks_policy_config *policy,
    int uid_map_fd,
    bool protocol_from_context,
    size_t *bypass_jumps,
    size_t *bypass_jump_count,
    size_t *drop_jumps,
    size_t *drop_jump_count);
void bpf2socks_cgroup_dns_force_proxy_policy(
    struct bpf_builder *builder,
    const struct bpf2socks_policy_config *policy,
    uint8_t port_reg,
    bool protocol_from_context,
    size_t *force_proxy_jumps,
    size_t *force_proxy_jump_count,
    size_t *bypass_jumps,
    size_t *bypass_jump_count);
size_t bpf2socks_cgroup_connected_udp_dns_continue(
    struct bpf_builder *builder,
    const struct bpf2socks_policy_config *policy,
    uint8_t port_reg);
void bpf2socks_cgroup_patch_connected_udp_dns_continue(struct bpf_builder *builder, size_t jump);
void bpf2socks_cgroup_ipsec_udp_bypass_from_port(
    struct bpf_builder *builder,
    bool protocol_from_context,
    uint8_t port_reg,
    size_t *bypass_jumps,
    size_t *bypass_jump_count);
void bpf2socks_cgroup_ipv4_policy_checks_from_regs(
    struct bpf_builder *builder,
    int proxy_cidr4_map_fd,
    int bypass_private_cidr4_map_fd,
    int local_interface_cidr4_map_fd,
    int direct_cidr4_map_fd,
    int ignored_ifindex_map_fd,
    int ignored_route_cidr4_map_fd,
    size_t *force_proxy_jumps,
    size_t *force_proxy_jump_count,
    size_t *bypass_jumps,
    size_t *bypass_jump_count);
void bpf2socks_cgroup_ipv4_mapped_ipv6_check_jumps(
    struct bpf_builder *builder,
    size_t *not_mapped_jumps,
    size_t *not_mapped_jump_count);
void bpf2socks_cgroup_ipv6_policy_checks(
    struct bpf_builder *builder,
    int proxy_cidr6_map_fd,
    int bypass_private_cidr6_map_fd,
    int local_interface_cidr6_map_fd,
    int direct_cidr6_map_fd,
    int ignored_ifindex_map_fd,
    int ignored_route_cidr6_map_fd,
    size_t *force_proxy_jumps,
    size_t *force_proxy_jump_count,
    size_t *bypass_jumps,
    size_t *bypass_jump_count);

void bpf2socks_cgroup_connected_udp_original_flag(
    struct bpf_builder *builder,
    bool protocol_from_context);
void bpf2socks_cgroup_udp_peer_cache_update_v4mapped(
    struct bpf_builder *builder,
    int udp_peer_map_fd,
    size_t *bypass_jumps,
    size_t *bypass_jump_count);
void bpf2socks_cgroup_udp_peer_cache_update(
    struct bpf_builder *builder,
    int udp_peer_map_fd,
    bool ipv6,
    size_t *bypass_jumps,
    size_t *bypass_jump_count);
void bpf2socks_cgroup_udp_peer_cache_restore_v4(
    struct bpf_builder *builder,
    int udp_peer_map_fd);
void bpf2socks_cgroup_udp_peer_cache_restore_v6(
    struct bpf_builder *builder,
    int udp_peer_map_fd);
void bpf2socks_cgroup_tcp_peer_record(struct bpf_builder *builder, int tcp_peer_map_fd);
void bpf2socks_cgroup_tcp_peer_restore(
    struct bpf_builder *builder,
    int tcp_peer_map_fd,
    bool ipv6,
    size_t *done_jumps,
    size_t *done_jump_count);
void bpf2socks_cgroup_connected_udp_send_reuse(
    struct bpf_builder *builder,
    int token_map_fd,
    bool ipv6,
    bool mapped);

void bpf2socks_cgroup_token_update_and_rewrite_v4(
    struct bpf_builder *builder,
    const struct bpf2socks_runtime_config *config,
    int token_map_fd,
    bool protocol_from_context,
    bool mapped,
    size_t *drop_jumps,
    size_t *drop_jump_count);
void bpf2socks_cgroup_token_update_and_rewrite_v6(
    struct bpf_builder *builder,
    const struct bpf2socks_runtime_config *config,
    int token_map_fd,
    bool protocol_from_context,
    size_t *drop_jumps,
    size_t *drop_jump_count);

#endif
