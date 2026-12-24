// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "bpf/cgroup/emit.h"
#include "bpf/cgroup/program.h"
#include "bpf/syscall.h"
#include "core/token.h"

#include <arpa/inet.h>
#include <errno.h>
#include <string.h>

/* Instruction-level generation of the cgroup connect/sendmsg/recvmsg/getpeername programs. */

static void emit_ipv4_mapped_ipv4_policy_and_token_from_regs(
    struct bpf_builder *builder,
    const struct bpf2socks_runtime_config *config,
    const struct bpf2socks_bpf_runtime *maps,
    bool protocol_from_context,
    size_t *bypass_jumps,
    size_t *bypass_jump_count,
    size_t *drop_jumps,
    size_t *drop_jump_count,
    size_t *allow_jumps,
    size_t *allow_jump_count) {
    const struct bpf2socks_policy_config *policy = &config->policy;
    size_t force_proxy_jumps[16];
    size_t force_proxy_jump_count = 0;

    emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_7, STACK_SAVED_V4_ADDR));
    emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_8, STACK_SAVED_V4_PORT));
    bpf2socks_cgroup_dns_force_proxy_policy(
        builder,
        policy,
        BPF_REG_8,
        protocol_from_context,
        force_proxy_jumps,
        &force_proxy_jump_count, bypass_jumps, bypass_jump_count);
    bpf2socks_cgroup_uid_policy(builder, policy, policy->mode, maps->uid_map_fd, bypass_jumps, bypass_jump_count, drop_jumps, drop_jump_count);
    emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_10, STACK_SAVED_V4_ADDR));
    emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_8, BPF_REG_10, STACK_SAVED_V4_PORT));
    if (policy->enable_dns_enhancement) {
        force_proxy_jumps[force_proxy_jump_count++] =
            emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_8, htons(53), 0));
    }
    bpf2socks_cgroup_ipv4_policy_checks_from_regs(
        builder,
        maps->proxy_cidr4_map_fd,
        maps->bypass_private_cidr4_map_fd,
        maps->local_interface_cidr4_map_fd,
        maps->direct_cidr4_map_fd,
        maps->ignored_ifindex_map_fd,
        maps->ignored_route_cidr4_map_fd,
        force_proxy_jumps,
        &force_proxy_jump_count,
        bypass_jumps,
        bypass_jump_count);
    size_t token_input_label = builder->count;
    for (size_t i = 0; i < force_proxy_jump_count; ++i) {
        patch_jump(builder, force_proxy_jumps[i], token_input_label);
    }
    emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_10, STACK_SAVED_V4_ADDR));
    emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_8, BPF_REG_10, STACK_SAVED_V4_PORT));
    bpf2socks_cgroup_token_update_and_rewrite_v4(
        builder,
        config,
        maps->token_map_fd,
        protocol_from_context,
        true,
        drop_jumps,
        drop_jump_count);
    allow_jumps[(*allow_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JA, 0, 0, 0));
}

static void emit_ipv4_mapped_ipv6_branch(
    struct bpf_builder *builder,
    const struct bpf2socks_runtime_config *config,
    const struct bpf2socks_bpf_runtime *maps,
    bool protocol_from_context,
    size_t *bypass_jumps,
    size_t *bypass_jump_count,
    size_t *drop_jumps,
    size_t *drop_jump_count,
    size_t *allow_jumps,
    size_t *allow_jump_count) {
    size_t continue_jumps[8];
    size_t continue_jump_count = 0;
    size_t mapped_jumps[2];
    size_t mapped_jump_count = 0;

    if (!protocol_from_context) {
        bpf2socks_cgroup_ipv4_mapped_ipv6_check_jumps(builder, continue_jumps, &continue_jump_count);
        emit(builder, BPF_MOV64_REG(BPF_REG_7, BPF_REG_4));
        emit(builder, BPF_MOV64_REG(BPF_REG_8, BPF_REG_5));
        mapped_jumps[mapped_jump_count++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JA, 0, 0, 0));
        for (size_t i = 0; i < continue_jump_count; ++i) {
            patch_jump(builder, continue_jumps[i], builder->count);
        }
        continue_jump_count = 0;

        emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_7));
        emit(builder, BPF_ALU64_REG_OP(BPF_OR, BPF_REG_2, BPF_REG_8));
        emit(builder, BPF_ALU64_REG_OP(BPF_OR, BPF_REG_2, BPF_REG_9));
        emit(builder, BPF_ALU64_REG_OP(BPF_OR, BPF_REG_2, BPF_REG_4));
        continue_jumps[continue_jump_count++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, 0, 0));
        emit(builder, BPF_MOV64_IMM(BPF_REG_7, 0));
        emit(builder, BPF_MOV64_IMM(BPF_REG_8, 0));
        bpf2socks_cgroup_udp_peer_cache_restore_v4(builder, maps->udp_peer_map_fd);
        continue_jumps[continue_jump_count++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_7, 0, 0));
        continue_jumps[continue_jump_count++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_8, 0, 0));
        mapped_jumps[mapped_jump_count++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JA, 0, 0, 0));
    } else {
        emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_6, offsetof(struct bpf_sock_addr, protocol)));
        emit(builder, BPF_MOV64_REG(BPF_REG_3, BPF_REG_2));
        size_t tcp_connect = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_2, BPF2SOCKS_PROTO_TCP, 0));
        continue_jumps[continue_jump_count++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, BPF2SOCKS_PROTO_UDP, 0));
        patch_jump(builder, tcp_connect, builder->count);
        bpf2socks_cgroup_ipv4_mapped_ipv6_check_jumps(builder, continue_jumps, &continue_jump_count);
        emit(builder, BPF_MOV64_REG(BPF_REG_7, BPF_REG_4));
        emit(builder, BPF_MOV64_REG(BPF_REG_8, BPF_REG_5));
        size_t tcp_policy = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_3, BPF2SOCKS_PROTO_TCP, 0));
        bpf2socks_cgroup_udp_peer_cache_update_v4mapped(builder, maps->udp_peer_map_fd, bypass_jumps, bypass_jump_count);
        patch_jump(builder, tcp_policy, builder->count);
    }

    size_t policy_label = builder->count;
    for (size_t i = 0; i < mapped_jump_count; ++i) {
        patch_jump(builder, mapped_jumps[i], policy_label);
    }
    emit_ipv4_mapped_ipv4_policy_and_token_from_regs(
        builder,
        config,
        maps,
        protocol_from_context,
        bypass_jumps,
        bypass_jump_count,
        drop_jumps,
        drop_jump_count,
        allow_jumps,
        allow_jump_count);
    size_t continue_label = builder->count;
    for (size_t i = 0; i < continue_jump_count; ++i) {
        patch_jump(builder, continue_jumps[i], continue_label);
    }
}

static int build4(
    const struct bpf2socks_runtime_config *config,
    const struct bpf2socks_bpf_runtime *maps,
    enum bpf_attach_type attach_type,
    const char *name,
    bool log_error) {
    const struct bpf2socks_policy_config *policy = &config->policy;
    bool protocol_from_context = attach_type == BPF_CGROUP_INET4_CONNECT;
    struct bpf_builder b = {0};
    size_t bypass_jumps[96];
    size_t bypass_jump_count = 0;
    size_t drop_jumps[16];
    size_t drop_jump_count = 0;
    size_t force_proxy_jumps[16];
    size_t force_proxy_jump_count = 0;

    emit(&b, BPF_MOV64_REG(BPF_REG_6, BPF_REG_1));
    bpf2socks_cgroup_self_bypass_policy(&b, policy, bypass_jumps, &bypass_jump_count);
    bpf2socks_cgroup_socket_shape_bypass(&b, attach_type, maps->default_network_map_fd, bypass_jumps, &bypass_jump_count);
    bpf2socks_cgroup_dns_forced_bypass(&b, policy, maps->uid_map_fd, protocol_from_context,
        bypass_jumps, &bypass_jump_count, drop_jumps, &drop_jump_count);
    if (attach_type == BPF_CGROUP_UDP4_SENDMSG) {
        bpf2socks_cgroup_connected_udp_send_reuse(&b, maps->token_map_fd, false, false);
    }
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip4)));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_8, BPF_REG_6, offsetof(struct bpf_sock_addr, user_port)));
    bpf2socks_cgroup_ipsec_udp_bypass_from_port(
        &b, protocol_from_context, BPF_REG_8, bypass_jumps, &bypass_jump_count);
    // Connected UDP send() may not hit UDP_SENDMSG on Android kernels, so CONNECT must continue to policy.
    // GETPEERNAME restores the original peer on kernels supporting that hook.
    if (protocol_from_context) {
        emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_6, offsetof(struct bpf_sock_addr, protocol)));
        size_t tcp_connect = emit_jump(&b, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_2, BPF2SOCKS_PROTO_TCP, 0));
        bypass_jumps[bypass_jump_count++] =
            emit_jump(&b, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, BPF2SOCKS_PROTO_UDP, 0));
        size_t dns_continue = bpf2socks_cgroup_connected_udp_dns_continue(&b, policy, BPF_REG_8);
        bpf2socks_cgroup_udp_peer_cache_update(&b, maps->udp_peer_map_fd, false, bypass_jumps, &bypass_jump_count);
        bpf2socks_cgroup_patch_connected_udp_dns_continue(&b, dns_continue);
        patch_jump(&b, tcp_connect, b.count);
    }
    if (!protocol_from_context) {
        bpf2socks_cgroup_udp_peer_cache_restore_v4(&b, maps->udp_peer_map_fd);
    }
    bpf2socks_cgroup_dns_force_proxy_policy(
        &b,
        policy,
        BPF_REG_8,
        protocol_from_context,
        force_proxy_jumps,
        &force_proxy_jump_count, bypass_jumps, &bypass_jump_count);
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_7, STACK_SAVED_V4_ADDR));
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_8, STACK_SAVED_V4_PORT));
    bpf2socks_cgroup_uid_policy(&b, policy, policy->mode, maps->uid_map_fd, bypass_jumps, &bypass_jump_count, drop_jumps, &drop_jump_count);
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_10, STACK_SAVED_V4_ADDR));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_8, BPF_REG_10, STACK_SAVED_V4_PORT));
    if (policy->enable_dns_enhancement) {
        force_proxy_jumps[force_proxy_jump_count++] =
            emit_jump(&b, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_8, htons(53), 0));
    }
    bpf2socks_cgroup_ipv4_policy_checks_from_regs(
        &b,
        maps->proxy_cidr4_map_fd,
        maps->bypass_private_cidr4_map_fd,
        maps->local_interface_cidr4_map_fd,
        maps->direct_cidr4_map_fd,
        maps->ignored_ifindex_map_fd,
        maps->ignored_route_cidr4_map_fd,
        force_proxy_jumps,
        &force_proxy_jump_count,
        bypass_jumps,
        &bypass_jump_count);
    for (size_t i = 0; i < force_proxy_jump_count; ++i) {
        patch_jump(&b, force_proxy_jumps[i], b.count);
    }
    bpf2socks_cgroup_token_update_and_rewrite_v4(
        &b,
        config,
        maps->token_map_fd,
        protocol_from_context,
        false,
        drop_jumps,
        &drop_jump_count);
    if (protocol_from_context) {
        bpf2socks_cgroup_tcp_peer_record(&b, maps->tcp_peer_map_fd);
    }
    size_t allow_label = emit_exit(&b, 1);
    size_t drop_label = emit_exit(&b, 0);

    for (size_t i = 0; i < bypass_jump_count; ++i) {
        patch_jump(&b, bypass_jumps[i], allow_label);
    }
    for (size_t i = 0; i < drop_jump_count; ++i) {
        patch_jump(&b, drop_jumps[i], drop_label);
    }

    if (b.overflow) {
        errno = EMSGSIZE;
        return -1;
    }
    return bpf2socks_bpf_prog_load(
        b.insns,
        b.count,
        name,
        BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
        attach_type,
        log_error);
}

static int build6(
    const struct bpf2socks_runtime_config *config,
    const struct bpf2socks_bpf_runtime *maps,
    enum bpf_attach_type attach_type,
    const char *name,
    bool log_error) {
    const struct bpf2socks_policy_config *policy = &config->policy;
    bool protocol_from_context = attach_type == BPF_CGROUP_INET6_CONNECT;
    struct bpf_builder b = {0};
    size_t bypass_jumps[96];
    size_t bypass_jump_count = 0;
    size_t drop_jumps[16];
    size_t drop_jump_count = 0;
    size_t force_proxy_jumps[16];
    size_t force_proxy_jump_count = 0;
    size_t allow_jumps[16];
    size_t allow_jump_count = 0;

    emit(&b, BPF_MOV64_REG(BPF_REG_6, BPF_REG_1));
    bpf2socks_cgroup_self_bypass_policy(&b, policy, bypass_jumps, &bypass_jump_count);
    bpf2socks_cgroup_socket_shape_bypass(&b, attach_type, maps->default_network_map_fd, bypass_jumps, &bypass_jump_count);
    bpf2socks_cgroup_dns_forced_bypass(&b, policy, maps->uid_map_fd, protocol_from_context,
        bypass_jumps, &bypass_jump_count, drop_jumps, &drop_jump_count);
    if (attach_type == BPF_CGROUP_UDP6_SENDMSG) {
        bpf2socks_cgroup_connected_udp_send_reuse(&b, maps->token_map_fd, true, true);
        bpf2socks_cgroup_connected_udp_send_reuse(&b, maps->token_map_fd, true, false);
    }
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6)));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_8, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6) + 4));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_9, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6) + 8));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_4, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6) + 12));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_5, BPF_REG_6, offsetof(struct bpf_sock_addr, user_port)));
    bpf2socks_cgroup_ipsec_udp_bypass_from_port(
        &b, protocol_from_context, BPF_REG_5, bypass_jumps, &bypass_jump_count);
    emit_ipv4_mapped_ipv6_branch(
        &b,
        config,
        maps,
        protocol_from_context,
        bypass_jumps,
        &bypass_jump_count,
        drop_jumps,
        &drop_jump_count,
        allow_jumps,
        &allow_jump_count);
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6)));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_8, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6) + 4));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_9, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6) + 8));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_4, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6) + 12));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_5, BPF_REG_6, offsetof(struct bpf_sock_addr, user_port)));
    // Connected UDP send() may not hit UDP_SENDMSG on Android kernels. Rewrite at CONNECT so all
    // packets reach the bridge; UDP6_SENDMSG remains a fallback for sendmsg() callers.
    if (protocol_from_context) {
        emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_6, offsetof(struct bpf_sock_addr, protocol)));
        size_t tcp_connect = emit_jump(&b, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_2, BPF2SOCKS_PROTO_TCP, 0));
        bypass_jumps[bypass_jump_count++] =
            emit_jump(&b, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, BPF2SOCKS_PROTO_UDP, 0));
        size_t dns_continue = bpf2socks_cgroup_connected_udp_dns_continue(&b, policy, BPF_REG_5);
        bpf2socks_cgroup_udp_peer_cache_update(&b, maps->udp_peer_map_fd, true, bypass_jumps, &bypass_jump_count);
        // map_update_elem() invalidates R1-R5. Reload the destination before either the DNS
        // continuation or the common IPv6 policy path reads the address and port registers.
        emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6)));
        emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_8, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6) + 4));
        emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_9, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6) + 8));
        emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_4, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6) + 12));
        emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_5, BPF_REG_6, offsetof(struct bpf_sock_addr, user_port)));
        bpf2socks_cgroup_patch_connected_udp_dns_continue(&b, dns_continue);
        patch_jump(&b, tcp_connect, b.count);
    }
    if (!protocol_from_context) {
        bpf2socks_cgroup_udp_peer_cache_restore_v6(&b, maps->udp_peer_map_fd);
    }
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_7, STACK_SAVED_V6_WORD0));
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_8, STACK_SAVED_V6_WORD1));
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_9, STACK_SAVED_V6_WORD2));
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_4, STACK_SAVED_V6_LAST_WORD));
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_5, STACK_SAVED_PORT));
    bpf2socks_cgroup_dns_force_proxy_policy(
        &b,
        policy,
        BPF_REG_5,
        protocol_from_context,
        force_proxy_jumps,
        &force_proxy_jump_count, bypass_jumps, &bypass_jump_count);
    if (!policy->enable_ipv6) {
        if (policy->enable_dns_enhancement) {
            // Intercept selected DNS even with general IPv6 proxying disabled.
            bypass_jumps[bypass_jump_count++] =
                emit_jump(&b, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_5, htons(53), 0));
            bpf2socks_cgroup_uid_policy(&b, policy, policy->mode, maps->uid_map_fd, bypass_jumps, &bypass_jump_count, drop_jumps, &drop_jump_count);
            force_proxy_jumps[force_proxy_jump_count++] =
                emit_jump(&b, BPF_JMP_IMM_OP(BPF_JA, 0, 0, 0));
        } else {
            bypass_jumps[bypass_jump_count++] =
                emit_jump(&b, BPF_JMP_IMM_OP(BPF_JA, 0, 0, 0));
        }
    } else {
        bpf2socks_cgroup_uid_policy(&b, policy, policy->mode, maps->uid_map_fd, bypass_jumps, &bypass_jump_count, drop_jumps, &drop_jump_count);
        emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_10, STACK_SAVED_V6_WORD0));
        emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_8, BPF_REG_10, STACK_SAVED_V6_WORD1));
        emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_9, BPF_REG_10, STACK_SAVED_V6_WORD2));
        emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_4, BPF_REG_10, STACK_SAVED_V6_LAST_WORD));
        emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_5, BPF_REG_10, STACK_SAVED_PORT));
        if (policy->enable_dns_enhancement) {
            force_proxy_jumps[force_proxy_jump_count++] =
                emit_jump(&b, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_5, htons(53), 0));
        }
        bpf2socks_cgroup_ipv6_policy_checks(
            &b,
            maps->proxy_cidr6_map_fd,
            maps->bypass_private_cidr6_map_fd,
            maps->local_interface_cidr6_map_fd,
            maps->direct_cidr6_map_fd,
            maps->ignored_ifindex_map_fd,
            maps->ignored_route_cidr6_map_fd,
            force_proxy_jumps,
            &force_proxy_jump_count,
            bypass_jumps,
            &bypass_jump_count);
    }
    size_t token_input_label = b.count;
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_10, STACK_SAVED_V6_WORD0));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_8, BPF_REG_10, STACK_SAVED_V6_WORD1));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_9, BPF_REG_10, STACK_SAVED_V6_WORD2));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_4, BPF_REG_10, STACK_SAVED_V6_LAST_WORD));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_5, BPF_REG_10, STACK_SAVED_PORT));
    for (size_t i = 0; i < force_proxy_jump_count; ++i) {
        patch_jump(&b, force_proxy_jumps[i], token_input_label);
    }
    bpf2socks_cgroup_token_update_and_rewrite_v6(
        &b,
        config,
        maps->token_map_fd,
        protocol_from_context,
        drop_jumps,
        &drop_jump_count);
    /* The v4-mapped branch's rewrite joins here too. */
    size_t rewritten_label = b.count;
    if (protocol_from_context) {
        bpf2socks_cgroup_tcp_peer_record(&b, maps->tcp_peer_map_fd);
    }
    size_t allow_label = emit_exit(&b, 1);
    size_t drop_label = emit_exit(&b, 0);

    for (size_t i = 0; i < bypass_jump_count; ++i) {
        patch_jump(&b, bypass_jumps[i], allow_label);
    }
    for (size_t i = 0; i < allow_jump_count; ++i) {
        patch_jump(&b, allow_jumps[i], rewritten_label);
    }
    for (size_t i = 0; i < drop_jump_count; ++i) {
        patch_jump(&b, drop_jumps[i], drop_label);
    }

    if (b.overflow) {
        errno = EMSGSIZE;
        return -1;
    }
    return bpf2socks_bpf_prog_load(
        b.insns,
        b.count,
        name,
        BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
        attach_type,
        log_error);
}

static int build_mapped6(
    const struct bpf2socks_runtime_config *config,
    const struct bpf2socks_bpf_runtime *maps,
    enum bpf_attach_type attach_type,
    const char *name,
    bool log_error) {
    const struct bpf2socks_policy_config *policy = &config->policy;
    bool protocol_from_context = attach_type == BPF_CGROUP_INET6_CONNECT;
    struct bpf_builder b = {0};
    size_t bypass_jumps[96];
    size_t bypass_jump_count = 0;
    size_t drop_jumps[16];
    size_t drop_jump_count = 0;
    size_t allow_jumps[16];
    size_t allow_jump_count = 0;

    emit(&b, BPF_MOV64_REG(BPF_REG_6, BPF_REG_1));
    bpf2socks_cgroup_self_bypass_policy(&b, policy, bypass_jumps, &bypass_jump_count);
    bpf2socks_cgroup_socket_shape_bypass(&b, attach_type, maps->default_network_map_fd, bypass_jumps, &bypass_jump_count);
    bpf2socks_cgroup_dns_forced_bypass(&b, policy, maps->uid_map_fd, protocol_from_context,
        bypass_jumps, &bypass_jump_count, drop_jumps, &drop_jump_count);
    if (attach_type == BPF_CGROUP_UDP6_SENDMSG) {
        bpf2socks_cgroup_connected_udp_send_reuse(&b, maps->token_map_fd, true, true);
    }
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6)));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_8, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6) + 4));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_9, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6) + 8));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_4, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6) + 12));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_5, BPF_REG_6, offsetof(struct bpf_sock_addr, user_port)));
    bpf2socks_cgroup_ipsec_udp_bypass_from_port(
        &b, protocol_from_context, BPF_REG_5, bypass_jumps, &bypass_jump_count);
    emit_ipv4_mapped_ipv6_branch(
        &b,
        config,
        maps,
        protocol_from_context,
        bypass_jumps,
        &bypass_jump_count,
        drop_jumps,
        &drop_jump_count,
        allow_jumps,
        &allow_jump_count);
    size_t allow_label = emit_exit(&b, 1);
    /* Only the v4-mapped rewrite reaches the peer record. */
    size_t rewritten_label = b.count;
    if (protocol_from_context) {
        bpf2socks_cgroup_tcp_peer_record(&b, maps->tcp_peer_map_fd);
    }
    (void)emit_exit(&b, 1);
    size_t drop_label = emit_exit(&b, 0);

    for (size_t i = 0; i < bypass_jump_count; ++i) {
        patch_jump(&b, bypass_jumps[i], allow_label);
    }
    for (size_t i = 0; i < allow_jump_count; ++i) {
        patch_jump(&b, allow_jumps[i], rewritten_label);
    }
    for (size_t i = 0; i < drop_jump_count; ++i) {
        patch_jump(&b, drop_jumps[i], drop_label);
    }

    if (b.overflow) {
        errno = EMSGSIZE;
        return -1;
    }
    return bpf2socks_bpf_prog_load(
        b.insns,
        b.count,
        name,
        BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
        attach_type,
        log_error);
}

static int build_reverse4(
    const struct bpf2socks_runtime_config *config,
    int token_map_fd,
    int tcp_peer_map_fd,
    enum bpf_attach_type attach_type,
    const char *name,
    bool log_error) {
    struct bpf_builder b = {0};
    size_t bypass_jumps[8];
    size_t bypass_jump_count = 0;

    emit(&b, BPF_MOV64_REG(BPF_REG_6, BPF_REG_1));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_6, offsetof(struct bpf_sock_addr, type)));
    size_t tcp_done_jumps[8];
    size_t tcp_done_jump_count = 0;
    if (tcp_peer_map_fd >= 0) {
        size_t not_stream = emit_jump(&b, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, SOCK_STREAM, 0));
        bpf2socks_cgroup_tcp_peer_restore(&b, tcp_peer_map_fd, false, tcp_done_jumps, &tcp_done_jump_count);
        patch_jump(&b, not_stream, b.count);
    }
    size_t non_udp = emit_jump(&b, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, SOCK_DGRAM, 0));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip4)));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_8, BPF_REG_6, offsetof(struct bpf_sock_addr, user_port)));

    emit(&b, BPF_MOV64_REG(BPF_REG_2, BPF_REG_7));
    emit(&b, BPF_ENDIAN_OP(BPF_REG_2, 32));
    uint32_t token_network_mask = ~BPF2SOCKS_TOKEN_IPV4_HOST_MASK;
    uint32_t token_prefix = bpf2socks_token_prefix_imm4(config->token_ipv4_prefix);
    emit(&b, BPF_ALU64_IMM_OP(BPF_AND, BPF_REG_2, token_network_mask));
    bypass_jumps[bypass_jump_count++] = emit_jump(&b, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, token_prefix, 0));

    emit_zero_region(&b, STACK_TOKEN_KEY, sizeof(struct bpf2socks_token_key));
    emit(&b, BPF_ST_MEM(BPF_B, BPF_REG_10, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, family), AF_INET));
    emit(&b, BPF_ST_MEM(BPF_B, BPF_REG_10, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, protocol), BPF2SOCKS_PROTO_UDP));
    emit(&b, BPF_ENDIAN_OP(BPF_REG_8, 16));
    emit(&b, BPF_STX_MEM(BPF_H, BPF_REG_10, BPF_REG_8, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, token_port)));
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_7, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, token_addr)));

    emit_ld_map_fd(&b, BPF_REG_1, token_map_fd);
    emit(&b, BPF_MOV64_REG(BPF_REG_2, BPF_REG_10));
    emit(&b, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_2, STACK_TOKEN_KEY));
    emit(&b, BPF_CALL_FUNC(BPF_FUNC_map_lookup_elem));
    bypass_jumps[bypass_jump_count++] = emit_jump(&b, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_0, 0, 0));

    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_0, offsetof(struct bpf2socks_original_dst, addr)));
    emit(&b, BPF_LDX_MEM(BPF_H, BPF_REG_8, BPF_REG_0, offsetof(struct bpf2socks_original_dst, port)));
    emit(&b, BPF_ENDIAN_OP(BPF_REG_8, 16));
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_6, BPF_REG_7, offsetof(struct bpf_sock_addr, user_ip4)));
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_6, BPF_REG_8, offsetof(struct bpf_sock_addr, user_port)));

    size_t allow_label = emit_exit(&b, 1);
    patch_jump(&b, non_udp, allow_label);
    for (size_t i = 0; i < tcp_done_jump_count; ++i) {
        patch_jump(&b, tcp_done_jumps[i], allow_label);
    }
    for (size_t i = 0; i < bypass_jump_count; ++i) {
        patch_jump(&b, bypass_jumps[i], allow_label);
    }

    if (b.overflow) {
        errno = EMSGSIZE;
        return -1;
    }
    return bpf2socks_bpf_prog_load(
        b.insns,
        b.count,
        name,
        BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
        attach_type,
        log_error);
}

static int build_reverse6(
    const struct bpf2socks_runtime_config *config,
    int token_map_fd,
    int tcp_peer_map_fd,
    enum bpf_attach_type attach_type,
    const char *name,
    bool log_error) {
    struct bpf_builder b = {0};
    size_t bypass_jumps[8];
    size_t bypass_jump_count = 0;

    emit(&b, BPF_MOV64_REG(BPF_REG_6, BPF_REG_1));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_6, offsetof(struct bpf_sock_addr, type)));
    size_t tcp_done_jumps[8];
    size_t tcp_done_jump_count = 0;
    if (tcp_peer_map_fd >= 0) {
        size_t not_stream = emit_jump(&b, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, SOCK_STREAM, 0));
        bpf2socks_cgroup_tcp_peer_restore(&b, tcp_peer_map_fd, true, tcp_done_jumps, &tcp_done_jump_count);
        patch_jump(&b, not_stream, b.count);
    }
    size_t non_udp = emit_jump(&b, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, SOCK_DGRAM, 0));

    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6)));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_8, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6) + 4));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_9, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6) + 8));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_4, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6) + 12));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_5, BPF_REG_6, offsetof(struct bpf_sock_addr, user_port)));
    bpf2socks_cgroup_ipv4_mapped_ipv6_check_jumps(&b, bypass_jumps, &bypass_jump_count);
    emit(&b, BPF_MOV64_REG(BPF_REG_2, BPF_REG_4));
    emit(&b, BPF_ENDIAN_OP(BPF_REG_2, 32));
    uint32_t token_network_mask = ~BPF2SOCKS_TOKEN_IPV4_HOST_MASK;
    uint32_t token_prefix = bpf2socks_token_prefix_imm4(config->token_ipv4_prefix);
    emit(&b, BPF_ALU64_IMM_OP(BPF_AND, BPF_REG_2, token_network_mask));
    bypass_jumps[bypass_jump_count++] = emit_jump(&b, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, token_prefix, 0));

    emit_zero_region(&b, STACK_TOKEN_KEY, sizeof(struct bpf2socks_token_key));
    emit(&b, BPF_ST_MEM(BPF_B, BPF_REG_10, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, family), AF_INET));
    emit(&b, BPF_ST_MEM(BPF_B, BPF_REG_10, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, protocol), BPF2SOCKS_PROTO_UDP));
    emit(&b, BPF_ENDIAN_OP(BPF_REG_5, 16));
    emit(&b, BPF_STX_MEM(BPF_H, BPF_REG_10, BPF_REG_5, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, token_port)));
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_4, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, token_addr)));

    emit_ld_map_fd(&b, BPF_REG_1, token_map_fd);
    emit(&b, BPF_MOV64_REG(BPF_REG_2, BPF_REG_10));
    emit(&b, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_2, STACK_TOKEN_KEY));
    emit(&b, BPF_CALL_FUNC(BPF_FUNC_map_lookup_elem));
    bypass_jumps[bypass_jump_count++] = emit_jump(&b, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_0, 0, 0));

    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_0, offsetof(struct bpf2socks_original_dst, addr)));
    emit(&b, BPF_LDX_MEM(BPF_H, BPF_REG_8, BPF_REG_0, offsetof(struct bpf2socks_original_dst, port)));
    emit(&b, BPF_ENDIAN_OP(BPF_REG_8, 16));
    emit_ctx_st32(&b, offsetof(struct bpf_sock_addr, user_ip6), 0);
    emit_ctx_st32(&b, offsetof(struct bpf_sock_addr, user_ip6) + 4, 0);
    emit_ctx_st32(&b, offsetof(struct bpf_sock_addr, user_ip6) + 8, 0xffff0000U);
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_6, BPF_REG_7, offsetof(struct bpf_sock_addr, user_ip6) + 12));
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_6, BPF_REG_8, offsetof(struct bpf_sock_addr, user_port)));
    size_t v4mapped_allow = emit_jump(&b, BPF_JMP_IMM_OP(BPF_JA, 0, 0, 0));

    size_t ipv6_lookup_label = b.count;
    for (size_t i = 0; i < bypass_jump_count; ++i) {
        patch_jump(&b, bypass_jumps[i], ipv6_lookup_label);
    }
    bypass_jump_count = 0;

    emit_zero_region(&b, STACK_TOKEN_KEY, sizeof(struct bpf2socks_token_key));
    emit(&b, BPF_ST_MEM(BPF_B, BPF_REG_10, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, family), AF_INET6));
    emit(&b, BPF_ST_MEM(BPF_B, BPF_REG_10, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, protocol), BPF2SOCKS_PROTO_UDP));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_6, offsetof(struct bpf_sock_addr, user_port)));
    emit(&b, BPF_ENDIAN_OP(BPF_REG_7, 16));
    emit(&b, BPF_STX_MEM(BPF_H, BPF_REG_10, BPF_REG_7, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, token_port)));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6)));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_8, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6) + 4));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_9, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6) + 8));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_4, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6) + 12));
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_7, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, token_addr)));
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_8, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, token_addr) + 4));
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_9, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, token_addr) + 8));
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_4, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, token_addr) + 12));

    emit_ld_map_fd(&b, BPF_REG_1, token_map_fd);
    emit(&b, BPF_MOV64_REG(BPF_REG_2, BPF_REG_10));
    emit(&b, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_2, STACK_TOKEN_KEY));
    emit(&b, BPF_CALL_FUNC(BPF_FUNC_map_lookup_elem));
    bypass_jumps[bypass_jump_count++] = emit_jump(&b, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_0, 0, 0));

    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_0, offsetof(struct bpf2socks_original_dst, addr)));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_8, BPF_REG_0, offsetof(struct bpf2socks_original_dst, addr) + 4));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_9, BPF_REG_0, offsetof(struct bpf2socks_original_dst, addr) + 8));
    emit(&b, BPF_LDX_MEM(BPF_W, BPF_REG_4, BPF_REG_0, offsetof(struct bpf2socks_original_dst, addr) + 12));
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_6, BPF_REG_7, offsetof(struct bpf_sock_addr, user_ip6)));
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_6, BPF_REG_8, offsetof(struct bpf_sock_addr, user_ip6) + 4));
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_6, BPF_REG_9, offsetof(struct bpf_sock_addr, user_ip6) + 8));
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_6, BPF_REG_4, offsetof(struct bpf_sock_addr, user_ip6) + 12));
    emit(&b, BPF_LDX_MEM(BPF_H, BPF_REG_7, BPF_REG_0, offsetof(struct bpf2socks_original_dst, port)));
    emit(&b, BPF_ENDIAN_OP(BPF_REG_7, 16));
    emit(&b, BPF_STX_MEM(BPF_W, BPF_REG_6, BPF_REG_7, offsetof(struct bpf_sock_addr, user_port)));

    size_t allow_label = emit_exit(&b, 1);
    patch_jump(&b, non_udp, allow_label);
    for (size_t i = 0; i < tcp_done_jump_count; ++i) {
        patch_jump(&b, tcp_done_jumps[i], allow_label);
    }
    for (size_t i = 0; i < bypass_jump_count; ++i) {
        patch_jump(&b, bypass_jumps[i], allow_label);
    }
    patch_jump(&b, v4mapped_allow, allow_label);

    if (b.overflow) {
        errno = EMSGSIZE;
        return -1;
    }
    return bpf2socks_bpf_prog_load(
        b.insns,
        b.count,
        name,
        BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
        attach_type,
        log_error);
}

int bpf2socks_cgroup_prog_build(
    const struct bpf2socks_runtime_config *config,
    const struct bpf2socks_bpf_runtime *maps,
    enum bpf_attach_type type,
    const char *name,
    bool log_error) {
    switch (type) {
    case BPF_CGROUP_INET4_CONNECT:
    case BPF_CGROUP_UDP4_SENDMSG:
        return build4(config, maps, type, name, log_error);
    case BPF_CGROUP_INET6_CONNECT:
    case BPF_CGROUP_UDP6_SENDMSG:
        return bpf2socks_needs_ipv6(config)
            ? build6(config, maps, type, name, log_error)
            : build_mapped6(config, maps, type, name, log_error);
    case BPF_CGROUP_UDP4_RECVMSG:
    case BPF_CGROUP_INET4_GETPEERNAME:
        return build_reverse4(config, maps->token_map_fd,
            type == BPF_CGROUP_INET4_GETPEERNAME ? maps->tcp_peer_map_fd : -1, type, name, log_error);
    case BPF_CGROUP_UDP6_RECVMSG:
    case BPF_CGROUP_INET6_GETPEERNAME:
        return build_reverse6(config, maps->token_map_fd,
            type == BPF_CGROUP_INET6_GETPEERNAME ? maps->tcp_peer_map_fd : -1, type, name, log_error);
    default:
        errno = EINVAL;
        return -1;
    }
}

int bpf2socks_cgroup_prog_load_noop(enum bpf_attach_type attach_type, const char *name) {
    struct bpf_insn insns[] = {
        BPF_MOV64_IMM(BPF_REG_0, 1),
        BPF_EXIT_INSN(),
    };
    return bpf2socks_bpf_prog_load(
        insns,
        BPF2SOCKS_ARRAY_SIZE(insns),
        name,
        BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
        attach_type,
        false);
}
