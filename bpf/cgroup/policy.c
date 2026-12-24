// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "bpf/cgroup/emit.h"
#include "bpf/cgroup/program.h"
#include "core/token.h"

#include <arpa/inet.h>
#include <errno.h>
#include <string.h>

#define BPF2SOCKS_MAX_INLINE_BYPASS_UIDS 16U
#define BPF2SOCKS_IKE_PORT 500U
#define BPF2SOCKS_NAT_T_PORT 4500U
#define BPF2SOCKS_DNS_TETHER_UID 1052U
#define BPF2SOCKS_LOOPBACK_IFINDEX 1U

size_t bpf2socks_cgroup_prog_inline_bypass_uid_count(const struct bpf2socks_policy_config *policy) {
    return policy->bypass_uid_count < BPF2SOCKS_MAX_INLINE_BYPASS_UIDS
        ? policy->bypass_uid_count
        : BPF2SOCKS_MAX_INLINE_BYPASS_UIDS;
}

void bpf2socks_cgroup_self_bypass_policy(
    struct bpf_builder *builder,
    const struct bpf2socks_policy_config *policy,
    size_t *bypass_jumps,
    size_t *bypass_jump_count) {
    emit(builder, BPF_CALL_FUNC(BPF_FUNC_get_current_uid_gid));
    emit(builder, BPF_MOV64_REG(BPF_REG_8, BPF_REG_0));
    emit(builder, BPF_ALU64_IMM_OP(BPF_RSH, BPF_REG_8, 32));
    bypass_jumps[(*bypass_jump_count)++] =
        emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_8, policy->self_bypass_gid, 0));
}

/*
 * Bypass a socket the app bound explicitly to a network other than a default
 * one (Network.bindSocket, bindProcessToNetwork), so a captive portal login
 * or a cellular-only service uses the network it chose. Sockets bound to a
 * default network, as QUIC connection migration does, stay proxied, and so
 * does everything while userspace has not published the default networks.
 */
static void emit_explicit_network_bypass(
    struct bpf_builder *builder,
    int default_network_map_fd,
    size_t *bypass_jumps,
    size_t *bypass_jump_count) {
    if (default_network_map_fd < 0) return;
    size_t skip[4];
    size_t skip_count = 0U;
    emit(builder, BPF_LDX_MEM(BPF_DW, BPF_REG_2, BPF_REG_6, offsetof(struct bpf_sock_addr, sk)));
    skip[skip_count++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_2, 0, 0));
    emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_3, BPF_REG_2, offsetof(struct bpf_sock, mark)));
    emit(builder, BPF_MOV64_REG(BPF_REG_4, BPF_REG_3));
    emit(builder, BPF_ALU32_IMM_OP(BPF_AND, BPF_REG_4, BPF2SOCKS_FWMARK_EXPLICIT));
    skip[skip_count++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_4, 0, 0));
    emit(builder, BPF_ALU32_IMM_OP(BPF_AND, BPF_REG_3, 0xffffU));
    skip[skip_count++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_3, 0, 0));
    emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_3, STACK_IFINDEX_KEY));
    emit(builder, BPF_ST_MEM(BPF_W, BPF_REG_10, STACK_UID_KEY, BPF2SOCKS_DEFAULT_NETWORK_READY_KEY));
    emit_ld_map_fd(builder, BPF_REG_1, default_network_map_fd);
    emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_10));
    emit(builder, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_2, STACK_UID_KEY));
    emit(builder, BPF_CALL_FUNC(BPF_FUNC_map_lookup_elem));
    skip[skip_count++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_0, 0, 0));
    emit_ld_map_fd(builder, BPF_REG_1, default_network_map_fd);
    emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_10));
    emit(builder, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_2, STACK_IFINDEX_KEY));
    emit(builder, BPF_CALL_FUNC(BPF_FUNC_map_lookup_elem));
    bypass_jumps[(*bypass_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_0, 0, 0));
    for (size_t i = 0U; i < skip_count; ++i) patch_jump(builder, skip[i], builder->count);
}

/*
 * Bypass sockets a token rewrite cannot carry: UDP-Lite, which the UDP
 * sendmsg hooks also see but the bridge cannot receive, and a socket bound
 * to a device other than loopback, whose datagrams cannot reach a loopback
 * token and whose replies arriving on loopback would not match it.
 */
void bpf2socks_cgroup_socket_shape_bypass(
    struct bpf_builder *builder,
    enum bpf_attach_type attach_type,
    int default_network_map_fd,
    size_t *bypass_jumps,
    size_t *bypass_jump_count) {
    if (attach_type == BPF_CGROUP_UDP4_SENDMSG || attach_type == BPF_CGROUP_UDP6_SENDMSG) {
        emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_6, offsetof(struct bpf_sock_addr, protocol)));
        bypass_jumps[(*bypass_jump_count)++] =
            emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, BPF2SOCKS_PROTO_UDP, 0));
    }
    emit(builder, BPF_LDX_MEM(BPF_DW, BPF_REG_2, BPF_REG_6, offsetof(struct bpf_sock_addr, sk)));
    size_t no_sock = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_2, 0, 0));
    emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_3, BPF_REG_2, offsetof(struct bpf_sock, bound_dev_if)));
    size_t unbound = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_3, 0, 0));
    bypass_jumps[(*bypass_jump_count)++] =
        emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_3, BPF2SOCKS_LOOPBACK_IFINDEX, 0));
    patch_jump(builder, no_sock, builder->count);
    patch_jump(builder, unbound, builder->count);
    emit_explicit_network_bypass(builder, default_network_map_fd, bypass_jumps, bypass_jump_count);
}

void bpf2socks_cgroup_uid_policy(
    struct bpf_builder *builder,
    const struct bpf2socks_policy_config *policy,
    uint32_t mode,
    int uid_map_fd,
    size_t *bypass_jumps,
    size_t *bypass_jump_count,
    size_t *drop_jumps,
    size_t *drop_jump_count) {
    size_t inline_count = bpf2socks_cgroup_prog_inline_bypass_uid_count(policy);
    bool needs_map = uid_map_fd >= 0;
    if (inline_count == 0U && !needs_map && mode == BPF2SOCKS_MODE_GLOBAL) return;

    emit(builder, BPF_CALL_FUNC(BPF_FUNC_get_current_uid_gid));
    emit(builder, BPF_MOV32_REG(BPF_REG_7, BPF_REG_0));
    for (size_t i = 0; i < inline_count; ++i) {
        bypass_jumps[(*bypass_jump_count)++] =
            emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_7, policy->bypass_uids[i], 0));
    }

    if (!needs_map) {
        if (mode != BPF2SOCKS_MODE_GLOBAL) {
            drop_jumps[(*drop_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JA, 0, 0, 0));
        }
        return;
    }

    emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_7, STACK_UID_KEY));
    emit_ld_map_fd(builder, BPF_REG_1, uid_map_fd);
    emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_10));
    emit(builder, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_2, STACK_UID_KEY));
    emit(builder, BPF_CALL_FUNC(BPF_FUNC_map_lookup_elem));
    emit(builder, BPF_MOV64_IMM(BPF_REG_8, 0));
    size_t uid_not_found = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_0, 0, 0));
    emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_8, BPF_REG_0, 0));
    patch_jump(builder, uid_not_found, builder->count);

    emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_8));
    emit(builder, BPF_ALU64_IMM_OP(BPF_AND, BPF_REG_2, BPF2SOCKS_UID_BYPASS));
    bypass_jumps[(*bypass_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, 0, 0));

    if (mode == BPF2SOCKS_MODE_GLOBAL) {
        return;
    }

    emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_8));
    emit(builder, BPF_ALU64_IMM_OP(BPF_AND, BPF_REG_2, BPF2SOCKS_UID_SELECTED));
    if (mode == BPF2SOCKS_MODE_WHITELIST) {
        bypass_jumps[(*bypass_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_2, 0, 0));
    } else if (mode == BPF2SOCKS_MODE_BLACKLIST) {
        bypass_jumps[(*bypass_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, 0, 0));
    } else {
        drop_jumps[(*drop_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JA, 0, 0, 0));
    }
}

/* UID bypass precedes marked DNS. Without enhancement this applies only to TCP. */
void bpf2socks_cgroup_dns_forced_bypass(
    struct bpf_builder *builder,
    const struct bpf2socks_policy_config *policy,
    int uid_map_fd,
    bool protocol_from_context,
    size_t *bypass_jumps,
    size_t *bypass_jump_count,
    size_t *drop_jumps,
    size_t *drop_jump_count) {
    if (!policy->enable_dns_hijack) return;
    size_t skip = (size_t)-1;
    if (!policy->enable_dns_enhancement && protocol_from_context) {
        emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_6, offsetof(struct bpf_sock_addr, type)));
        skip = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, SOCK_STREAM, 0));
    } else if (!policy->enable_dns_enhancement) {
        return;
    }
    bpf2socks_cgroup_uid_policy(builder, policy, BPF2SOCKS_MODE_GLOBAL, uid_map_fd, bypass_jumps,
        bypass_jump_count, drop_jumps, drop_jump_count);
    if (skip != (size_t)-1) patch_jump(builder, skip, builder->count);
}

static void emit_dns_enhancement_policy(
    struct bpf_builder *builder,
    uint8_t port_reg,
    size_t *force_proxy_jumps,
    size_t *force_proxy_jump_count,
    size_t *bypass_jumps,
    size_t *bypass_jump_count) {
    size_t not_dns = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, port_reg, htons(53), 0));
    emit(builder, BPF_LDX_MEM(BPF_DW, BPF_REG_2, BPF_REG_6, offsetof(struct bpf_sock_addr, sk)));
    size_t no_sock = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_2, 0, 0));
    emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_3, BPF_REG_2, offsetof(struct bpf_sock, mark)));
    emit(builder, BPF_ALU32_IMM_OP(BPF_AND, BPF_REG_3, BPF2SOCKS_DNS_MARK_MASK));
    bypass_jumps[(*bypass_jump_count)++] =
        emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_3, BPF2SOCKS_DNS_DIRECT_MARK, 0));
    force_proxy_jumps[(*force_proxy_jump_count)++] =
        emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_3, BPF2SOCKS_DNS_PROXY_DECISION, 0));
    patch_jump(builder, no_sock, builder->count);
    /* Match the iptables DNS exception after explicit marks and forced bypasses.
     * UDP sendmsg hooks also see UDP-Lite, which is not DNS over UDP. */
    emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_6, offsetof(struct bpf_sock_addr, protocol)));
    size_t tcp_dns = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_2, BPF2SOCKS_PROTO_TCP, 0));
    size_t not_dns_protocol = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, BPF2SOCKS_PROTO_UDP, 0));
    patch_jump(builder, tcp_dns, builder->count);
    emit(builder, BPF_CALL_FUNC(BPF_FUNC_get_current_uid_gid));
    emit(builder, BPF_MOV32_REG(BPF_REG_0, BPF_REG_0));
    force_proxy_jumps[(*force_proxy_jump_count)++] =
        emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_0, BPF2SOCKS_DNS_TETHER_UID, 0));
    patch_jump(builder, not_dns_protocol, builder->count);
    /* Other unmarked DNS reaches UID selection and then skips CIDR policy. */
    patch_jump(builder, not_dns, builder->count);
}

void bpf2socks_cgroup_dns_force_proxy_policy(
    struct bpf_builder *builder,
    const struct bpf2socks_policy_config *policy,
    uint8_t port_reg,
    bool protocol_from_context,
    size_t *force_proxy_jumps,
    size_t *force_proxy_jump_count,
    size_t *bypass_jumps,
    size_t *bypass_jump_count) {
    if (!policy->enable_dns_hijack) return;
    if (policy->enable_dns_enhancement) {
        emit_dns_enhancement_policy(builder, port_reg, force_proxy_jumps,
            force_proxy_jump_count, bypass_jumps, bypass_jump_count);
        if (port_reg == BPF_REG_5) {
            /* The UID helper clobbers R1-R5. Restore the saved IPv6 destination. */
            emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_4, BPF_REG_10, STACK_SAVED_V6_LAST_WORD));
            emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_5, BPF_REG_10, STACK_SAVED_PORT));
        }
        return;
    }

    size_t not_dns = (size_t)-1;
    if (protocol_from_context) {
        emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_6, offsetof(struct bpf_sock_addr, type)));
        size_t tcp_dns = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_2, SOCK_STREAM, 0));
        not_dns = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, SOCK_DGRAM, 0));
        patch_jump(builder, tcp_dns, builder->count);
    }
    force_proxy_jumps[(*force_proxy_jump_count)++] =
        emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, port_reg, htons(53), 0));
    if (not_dns != (size_t)-1) patch_jump(builder, not_dns, builder->count);
}

size_t bpf2socks_cgroup_connected_udp_dns_continue(
    struct bpf_builder *builder,
    const struct bpf2socks_policy_config *policy,
    uint8_t port_reg) {
    if (!policy->enable_dns_hijack) return (size_t)-1;

    size_t not_dns = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, port_reg, htons(53), 0));
    size_t dns_continue = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JA, 0, 0, 0));
    patch_jump(builder, not_dns, builder->count);
    return dns_continue;
}

void bpf2socks_cgroup_patch_connected_udp_dns_continue(struct bpf_builder *builder, size_t jump) {
    if (jump != (size_t)-1) {
        patch_jump(builder, jump, builder->count);
    }
}

void bpf2socks_cgroup_ipsec_udp_bypass_from_port(
    struct bpf_builder *builder,
    bool protocol_from_context,
    uint8_t port_reg,
    size_t *bypass_jumps,
    size_t *bypass_jump_count) {
    size_t not_udp = (size_t)-1;
    if (protocol_from_context) {
        emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_6, offsetof(struct bpf_sock_addr, type)));
        not_udp = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, SOCK_DGRAM, 0));
    }
    bypass_jumps[(*bypass_jump_count)++] =
        emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, port_reg, htons(BPF2SOCKS_IKE_PORT), 0));
    bypass_jumps[(*bypass_jump_count)++] =
        emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, port_reg, htons(BPF2SOCKS_NAT_T_PORT), 0));
    if (not_udp != (size_t)-1) patch_jump(builder, not_udp, builder->count);
}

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
    size_t *bypass_jump_count) {
    bypass_jumps[(*bypass_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_7, 0, 0));

    emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_7));
    emit(builder, BPF_ENDIAN_OP(BPF_REG_2, 32));
    emit(builder, BPF_ALU64_IMM_OP(BPF_AND, BPF_REG_2, 0xff000000U));
    bypass_jumps[(*bypass_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_2, 0x7f000000U, 0));

    if (local_interface_cidr4_map_fd >= 0) {
        emit(builder, BPF_ST_MEM(BPF_W, BPF_REG_10, STACK_LPM4_KEY, 32));
        emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_7, STACK_LPM4_KEY + (int)offsetof(struct bpf2socks_lpm4_key, addr)));
        emit_ld_map_fd(builder, BPF_REG_1, local_interface_cidr4_map_fd);
        emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_10));
        emit(builder, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_2, STACK_LPM4_KEY));
        emit(builder, BPF_CALL_FUNC(BPF_FUNC_map_lookup_elem));
        bypass_jumps[(*bypass_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_0, 0, 0));
    }

    if (proxy_cidr4_map_fd >= 0) {
        emit(builder, BPF_ST_MEM(BPF_W, BPF_REG_10, STACK_LPM4_KEY, 32));
        emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_7, STACK_LPM4_KEY + (int)offsetof(struct bpf2socks_lpm4_key, addr)));
        emit_ld_map_fd(builder, BPF_REG_1, proxy_cidr4_map_fd);
        emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_10));
        emit(builder, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_2, STACK_LPM4_KEY));
        emit(builder, BPF_CALL_FUNC(BPF_FUNC_map_lookup_elem));
        force_proxy_jumps[(*force_proxy_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_0, 0, 0));
    }

    if (bypass_private_cidr4_map_fd >= 0) {
        emit(builder, BPF_ST_MEM(BPF_W, BPF_REG_10, STACK_LPM4_KEY, 32));
        emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_7, STACK_LPM4_KEY + (int)offsetof(struct bpf2socks_lpm4_key, addr)));
        emit_ld_map_fd(builder, BPF_REG_1, bypass_private_cidr4_map_fd);
        emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_10));
        emit(builder, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_2, STACK_LPM4_KEY));
        emit(builder, BPF_CALL_FUNC(BPF_FUNC_map_lookup_elem));
        bypass_jumps[(*bypass_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_0, 0, 0));
    }

    if (ignored_ifindex_map_fd >= 0) {
        emit(builder, BPF_LDX_MEM(BPF_DW, BPF_REG_2, BPF_REG_6, offsetof(struct bpf_sock_addr, sk)));
        size_t no_sock = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_2, 0, 0));
        emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_3, BPF_REG_2, offsetof(struct bpf_sock, bound_dev_if)));
        size_t no_bound_if = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_3, 0, 0));
        emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_3, STACK_IFINDEX_KEY));
        emit_ld_map_fd(builder, BPF_REG_1, ignored_ifindex_map_fd);
        emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_10));
        emit(builder, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_2, STACK_IFINDEX_KEY));
        emit(builder, BPF_CALL_FUNC(BPF_FUNC_map_lookup_elem));
        bypass_jumps[(*bypass_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_0, 0, 0));
        patch_jump(builder, no_sock, builder->count);
        patch_jump(builder, no_bound_if, builder->count);
    }

    if (ignored_route_cidr4_map_fd >= 0) {
        emit(builder, BPF_ST_MEM(BPF_W, BPF_REG_10, STACK_LPM4_KEY, 32));
        emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_7, STACK_LPM4_KEY + (int)offsetof(struct bpf2socks_lpm4_key, addr)));
        emit_ld_map_fd(builder, BPF_REG_1, ignored_route_cidr4_map_fd);
        emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_10));
        emit(builder, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_2, STACK_LPM4_KEY));
        emit(builder, BPF_CALL_FUNC(BPF_FUNC_map_lookup_elem));
        bypass_jumps[(*bypass_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_0, 0, 0));
    }

    if (direct_cidr4_map_fd >= 0) {
        emit(builder, BPF_ST_MEM(BPF_W, BPF_REG_10, STACK_LPM4_KEY, 32));
        emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_7, STACK_LPM4_KEY + (int)offsetof(struct bpf2socks_lpm4_key, addr)));
        emit_ld_map_fd(builder, BPF_REG_1, direct_cidr4_map_fd);
        emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_10));
        emit(builder, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_2, STACK_LPM4_KEY));
        emit(builder, BPF_CALL_FUNC(BPF_FUNC_map_lookup_elem));
        bypass_jumps[(*bypass_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_0, 0, 0));
    }
}

void bpf2socks_cgroup_ipv4_mapped_ipv6_check_jumps(
    struct bpf_builder *builder,
    size_t *not_mapped_jumps,
    size_t *not_mapped_jump_count) {
    emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6)));
    not_mapped_jumps[(*not_mapped_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, 0, 0));
    emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6) + 4));
    not_mapped_jumps[(*not_mapped_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, 0, 0));
    emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_6, offsetof(struct bpf_sock_addr, user_ip6) + 8));
    emit(builder, BPF_ENDIAN_OP(BPF_REG_2, 32));
    not_mapped_jumps[(*not_mapped_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, 0x0000ffffU, 0));
}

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
    size_t *bypass_jump_count) {
    emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_7));
    emit(builder, BPF_ALU64_REG_OP(BPF_OR, BPF_REG_2, BPF_REG_8));
    emit(builder, BPF_ALU64_REG_OP(BPF_OR, BPF_REG_2, BPF_REG_9));
    size_t not_zero_or_loopback = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_2, 0, 0));
    emit(builder, BPF_MOV64_REG(BPF_REG_3, BPF_REG_4));
    emit(builder, BPF_ENDIAN_OP(BPF_REG_3, 32));
    bypass_jumps[(*bypass_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_3, 0, 0));
    bypass_jumps[(*bypass_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_3, 1, 0));
    patch_jump(builder, not_zero_or_loopback, builder->count);

    bool needs_lpm6_key =
        proxy_cidr6_map_fd >= 0 ||
        ignored_route_cidr6_map_fd >= 0 ||
        bypass_private_cidr6_map_fd >= 0 ||
        local_interface_cidr6_map_fd >= 0 ||
        direct_cidr6_map_fd >= 0;
    if (needs_lpm6_key) {
        emit_zero_region(builder, STACK_LPM6_KEY, sizeof(struct bpf2socks_lpm6_key));
        emit(builder, BPF_ST_MEM(BPF_W, BPF_REG_10, STACK_LPM6_KEY, 128));
        emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_7, STACK_LPM6_KEY + (int)offsetof(struct bpf2socks_lpm6_key, addr)));
        emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_8, STACK_LPM6_KEY + (int)offsetof(struct bpf2socks_lpm6_key, addr) + 4));
        emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_9, STACK_LPM6_KEY + (int)offsetof(struct bpf2socks_lpm6_key, addr) + 8));
        emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_4, STACK_LPM6_KEY + (int)offsetof(struct bpf2socks_lpm6_key, addr) + 12));
    }

    if (local_interface_cidr6_map_fd >= 0) {
        emit_ld_map_fd(builder, BPF_REG_1, local_interface_cidr6_map_fd);
        emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_10));
        emit(builder, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_2, STACK_LPM6_KEY));
        emit(builder, BPF_CALL_FUNC(BPF_FUNC_map_lookup_elem));
        bypass_jumps[(*bypass_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_0, 0, 0));
    }

    if (proxy_cidr6_map_fd >= 0) {
        emit_ld_map_fd(builder, BPF_REG_1, proxy_cidr6_map_fd);
        emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_10));
        emit(builder, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_2, STACK_LPM6_KEY));
        emit(builder, BPF_CALL_FUNC(BPF_FUNC_map_lookup_elem));
        force_proxy_jumps[(*force_proxy_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_0, 0, 0));
    }

    if (bypass_private_cidr6_map_fd >= 0) {
        emit_ld_map_fd(builder, BPF_REG_1, bypass_private_cidr6_map_fd);
        emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_10));
        emit(builder, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_2, STACK_LPM6_KEY));
        emit(builder, BPF_CALL_FUNC(BPF_FUNC_map_lookup_elem));
        bypass_jumps[(*bypass_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_0, 0, 0));
    }

    if (ignored_ifindex_map_fd >= 0) {
        emit(builder, BPF_LDX_MEM(BPF_DW, BPF_REG_2, BPF_REG_6, offsetof(struct bpf_sock_addr, sk)));
        size_t no_sock = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_2, 0, 0));
        emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_3, BPF_REG_2, offsetof(struct bpf_sock, bound_dev_if)));
        size_t no_bound_if = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_3, 0, 0));
        emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_3, STACK_IFINDEX_KEY));
        emit_ld_map_fd(builder, BPF_REG_1, ignored_ifindex_map_fd);
        emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_10));
        emit(builder, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_2, STACK_IFINDEX_KEY));
        emit(builder, BPF_CALL_FUNC(BPF_FUNC_map_lookup_elem));
        bypass_jumps[(*bypass_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_0, 0, 0));
        patch_jump(builder, no_sock, builder->count);
        patch_jump(builder, no_bound_if, builder->count);
    }

    if (ignored_route_cidr6_map_fd >= 0) {
        emit_ld_map_fd(builder, BPF_REG_1, ignored_route_cidr6_map_fd);
        emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_10));
        emit(builder, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_2, STACK_LPM6_KEY));
        emit(builder, BPF_CALL_FUNC(BPF_FUNC_map_lookup_elem));
        bypass_jumps[(*bypass_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_0, 0, 0));
    }

    if (direct_cidr6_map_fd >= 0) {
        emit_ld_map_fd(builder, BPF_REG_1, direct_cidr6_map_fd);
        emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_10));
        emit(builder, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_2, STACK_LPM6_KEY));
        emit(builder, BPF_CALL_FUNC(BPF_FUNC_map_lookup_elem));
        bypass_jumps[(*bypass_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_0, 0, 0));
    }
}
