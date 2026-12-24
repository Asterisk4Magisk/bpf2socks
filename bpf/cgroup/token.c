// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "bpf/cgroup/emit.h"
#include "bpf/cgroup/program.h"
#include "core/token.h"

#include <arpa/inet.h>
#include <errno.h>
#include <string.h>

/* dst = cookie ^ (cookie >> 32); clobbers r0-r5. */
static void emit_socket_cookie_fold(struct bpf_builder *builder, int dst_reg) {
    emit(builder, BPF_MOV64_REG(BPF_REG_1, BPF_REG_6));
    emit(builder, BPF_CALL_FUNC(BPF_FUNC_get_socket_cookie));
    emit(builder, BPF_MOV64_REG(dst_reg, BPF_REG_0));
    emit(builder, BPF_ALU64_IMM_OP(BPF_RSH, dst_reg, 32));
    emit(builder, BPF_ALU64_REG_OP(BPF_XOR, dst_reg, BPF_REG_0));
}

/* dst = (dst ^ src) * multiplier, 32-bit. */
static void emit_hash_mix(struct bpf_builder *builder, int dst_reg, int src_reg, uint32_t multiplier) {
    emit(builder, BPF_ALU32_REG_OP(BPF_XOR, dst_reg, src_reg));
    emit(builder, BPF_ALU32_IMM_OP(BPF_MUL, dst_reg, multiplier));
}

/* dst ^= dst >> shift; clobbers r2. */
static void emit_hash_finish(struct bpf_builder *builder, int dst_reg, uint32_t shift) {
    emit(builder, BPF_MOV32_REG(BPF_REG_2, dst_reg));
    emit(builder, BPF_ALU32_IMM_OP(BPF_RSH, BPF_REG_2, shift));
    emit(builder, BPF_ALU32_REG_OP(BPF_XOR, dst_reg, BPF_REG_2));
}

/*
 * r9 = flow token for an unconnected sendmsg(): a hash of the socket cookie
 * and the raw destination (r7 address, r8 port), so every datagram of a flow
 * maps to the same token instead of a fresh random one.
 */
static void emit_flow_token_v4(struct bpf_builder *builder, uint32_t token_prefix) {
    emit_socket_cookie_fold(builder, BPF_REG_9);
    emit_hash_mix(builder, BPF_REG_9, BPF_REG_7, 0x9e3779b1U);
    emit_hash_mix(builder, BPF_REG_9, BPF_REG_8, 0x85ebca6bU);
    emit_hash_finish(builder, BPF_REG_9, 15U);
    emit(builder, BPF_ALU32_IMM_OP(BPF_AND, BPF_REG_9, BPF2SOCKS_TOKEN_IPV4_HOST_MASK));
    emit(builder, BPF_ALU32_IMM_OP(BPF_OR, BPF_REG_9, token_prefix));
    emit(builder, BPF_ENDIAN_OP(BPF_REG_9, 32));
}

static void emit_insert_token(struct bpf_builder *builder, int token_map_fd) {
    emit_ld_map_fd(builder, BPF_REG_1, token_map_fd);
    emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_10));
    emit(builder, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_2, STACK_TOKEN_KEY));
    emit(builder, BPF_MOV64_REG(BPF_REG_3, BPF_REG_10));
    emit(builder, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_3, STACK_ORIGINAL_DST));
    emit(builder, BPF_MOV64_IMM(BPF_REG_4, BPF_NOEXIST));
    emit(builder, BPF_CALL_FUNC(BPF_FUNC_map_update_elem));
}

/* Keep the candidate in both the map key and the registers used by the rewrite. */
static void emit_random_token(struct bpf_builder *builder, bool ipv6, uint32_t token_prefix) {
    int addr = STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, token_addr);
    if (ipv6) {
        emit(builder, BPF_CALL_FUNC(BPF_FUNC_get_prandom_u32));
        emit(builder, BPF_MOV32_REG(BPF_REG_8, BPF_REG_0));
        emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_8, addr + 8));
    }
    emit(builder, BPF_CALL_FUNC(BPF_FUNC_get_prandom_u32));
    emit(builder, BPF_MOV32_REG(BPF_REG_9, BPF_REG_0));
    if (!ipv6) {
        emit(builder, BPF_ALU32_IMM_OP(BPF_AND, BPF_REG_9, BPF2SOCKS_TOKEN_IPV4_HOST_MASK));
        emit(builder, BPF_ALU32_IMM_OP(BPF_OR, BPF_REG_9, token_prefix));
        emit(builder, BPF_ENDIAN_OP(BPF_REG_9, 32));
    }
    emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_9, addr + (ipv6 ? 12 : 0)));
}

/* SENDMSG can reuse its stable key only when the full original value matches.
 * CONNECT and collision retries must never overwrite a live token. */
static void emit_publish_token(
    struct bpf_builder *builder,
    int token_map_fd,
    bool flow_token,
    bool ipv6,
    uint32_t token_prefix,
    size_t *drop_jumps,
    size_t *drop_jump_count) {
    emit(builder, BPF_CALL_FUNC(BPF_FUNC_get_current_uid_gid));
    emit(builder,
        BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_0,
            STACK_ORIGINAL_DST + (int)offsetof(struct bpf2socks_original_dst, uid)));
    enum { RANDOM_ATTEMPTS = 3 };
    size_t done_jumps[2 + RANDOM_ATTEMPTS - 1];
    size_t done_jump_count = 0U;
    size_t collision_jumps[sizeof(struct bpf2socks_original_dst) / sizeof(uint32_t)];
    size_t collision_jump_count = 0U;
    if (flow_token) {
        emit_ld_map_fd(builder, BPF_REG_1, token_map_fd);
        emit(builder, BPF_MOV64_REG(BPF_REG_2, BPF_REG_10));
        emit(builder, BPF_ALU64_IMM_OP(BPF_ADD, BPF_REG_2, STACK_TOKEN_KEY));
        emit(builder, BPF_CALL_FUNC(BPF_FUNC_map_lookup_elem));
        size_t missing = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_0, 0, 0));
        for (int off = 0; off < (int)sizeof(struct bpf2socks_original_dst); off += 4) {
            emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_0, off));
            emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_3, BPF_REG_10, STACK_ORIGINAL_DST + off));
            collision_jumps[collision_jump_count++] =
                emit_jump(builder, BPF_JMP_REG_OP(BPF_JNE, BPF_REG_2, BPF_REG_3, 0));
        }
        done_jumps[done_jump_count++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JA, 0, 0, 0));
        patch_jump(builder, missing, builder->count);
        emit_insert_token(builder, token_map_fd);
        done_jumps[done_jump_count++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_0, 0, 0));
        drop_jumps[(*drop_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_0, -EEXIST, 0));
        for (size_t i = 0U; i < collision_jump_count; ++i) patch_jump(builder, collision_jumps[i], builder->count);
    }

    /* Unroll in the builder so the kernel sees only forward jumps. */
    for (int attempt = 0; attempt < RANDOM_ATTEMPTS; ++attempt) {
        emit_random_token(builder, ipv6, token_prefix);
        emit_insert_token(builder, token_map_fd);
        if (attempt + 1 == RANDOM_ATTEMPTS) break;
        done_jumps[done_jump_count++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JEQ, BPF_REG_0, 0, 0));
        drop_jumps[(*drop_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_0, -EEXIST, 0));
    }
    drop_jumps[(*drop_jump_count)++] = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_0, 0, 0));
    for (size_t i = 0U; i < done_jump_count; ++i) patch_jump(builder, done_jumps[i], builder->count);
}

/* CONNECT covers both protocols. SENDMSG always handles a UDP flow. */
static void emit_token_protocol(struct bpf_builder *builder, bool protocol_from_context) {
    if (protocol_from_context) {
        emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_4, BPF_REG_6, offsetof(struct bpf_sock_addr, type)));
        emit(builder, BPF_MOV64_IMM(BPF_REG_5, BPF2SOCKS_PROTO_TCP));
        size_t not_udp = emit_jump(builder, BPF_JMP_IMM_OP(BPF_JNE, BPF_REG_4, SOCK_DGRAM, 0));
        emit(builder, BPF_MOV64_IMM(BPF_REG_5, BPF2SOCKS_PROTO_UDP));
        patch_jump(builder, not_udp, builder->count);
    } else {
        emit(builder, BPF_MOV64_IMM(BPF_REG_5, BPF2SOCKS_PROTO_UDP));
    }
}

void bpf2socks_cgroup_token_update_and_rewrite_v4(
    struct bpf_builder *builder,
    const struct bpf2socks_runtime_config *config,
    int token_map_fd,
    bool protocol_from_context,
    bool mapped,
    size_t *drop_jumps,
    size_t *drop_jump_count) {
    uint32_t token_prefix = bpf2socks_token_prefix_imm4(config->token_ipv4_prefix);
    if (!protocol_from_context) emit_flow_token_v4(builder, token_prefix);
    emit_token_protocol(builder, protocol_from_context);
    emit_zero_region(builder, STACK_TOKEN_KEY, sizeof(struct bpf2socks_token_key));
    emit_zero_region(builder, STACK_ORIGINAL_DST, sizeof(struct bpf2socks_original_dst));

    emit(builder, BPF_ST_MEM(BPF_B, BPF_REG_10, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, family), AF_INET));
    emit(builder, BPF_STX_MEM(BPF_B, BPF_REG_10, BPF_REG_5, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, protocol)));
    emit(builder, BPF_ST_MEM(BPF_H, BPF_REG_10, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, token_port), config->listen_port));
    if (!protocol_from_context) {
        emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_9, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, token_addr)));
    }

    emit(builder, BPF_ST_MEM(BPF_B, BPF_REG_10, STACK_ORIGINAL_DST + (int)offsetof(struct bpf2socks_original_dst, family), AF_INET));
    emit(builder, BPF_STX_MEM(BPF_B, BPF_REG_10, BPF_REG_5, STACK_ORIGINAL_DST + (int)offsetof(struct bpf2socks_original_dst, protocol)));
    emit(builder, BPF_ENDIAN_OP(BPF_REG_8, 16));
    emit(builder, BPF_STX_MEM(BPF_H, BPF_REG_10, BPF_REG_8, STACK_ORIGINAL_DST + (int)offsetof(struct bpf2socks_original_dst, port)));
    emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_7, STACK_ORIGINAL_DST + (int)offsetof(struct bpf2socks_original_dst, addr)));
    bpf2socks_cgroup_connected_udp_original_flag(builder, protocol_from_context);
    emit_publish_token(
        builder,
        token_map_fd,
        !protocol_from_context,
        false,
        token_prefix,
        drop_jumps,
        drop_jump_count);

    if (mapped) {
        emit_ctx_st32(builder, offsetof(struct bpf_sock_addr, user_ip6), 0);
        emit_ctx_st32(builder, offsetof(struct bpf_sock_addr, user_ip6) + 4, 0);
        emit_ctx_st32(builder, offsetof(struct bpf_sock_addr, user_ip6) + 8, 0xffff0000U);
        emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_6, BPF_REG_9, offsetof(struct bpf_sock_addr, user_ip6) + 12));
    } else {
        emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_6, BPF_REG_9, offsetof(struct bpf_sock_addr, user_ip4)));
    }
    emit_ctx_st32(builder, offsetof(struct bpf_sock_addr, user_port), htons(config->listen_port));
}

void bpf2socks_cgroup_token_update_and_rewrite_v6(
    struct bpf_builder *builder,
    const struct bpf2socks_runtime_config *config,
    int token_map_fd,
    bool protocol_from_context,
    size_t *drop_jumps,
    size_t *drop_jump_count) {
    uint32_t prefix0 = bpf2socks_token_prefix_word6(config->token_ipv6_prefix, 0U);
    uint32_t prefix1 = bpf2socks_token_prefix_word6(config->token_ipv6_prefix, 4U);

    emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_4, STACK_SAVED_V6_LAST_WORD));
    emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_5, STACK_SAVED_PORT));
    emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_8, STACK_SAVED_V6_WORD1));
    emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_9, STACK_SAVED_V6_WORD2));

    if (!protocol_from_context) {
        /* r8/r9 = flow token words from the cookie and the saved destination. */
        emit_socket_cookie_fold(builder, BPF_REG_8);
        emit_hash_mix(builder, BPF_REG_8, BPF_REG_7, 0x9e3779b1U);
        emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_3, BPF_REG_10, STACK_SAVED_V6_WORD1));
        emit_hash_mix(builder, BPF_REG_8, BPF_REG_3, 0x85ebca6bU);
        emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_3, BPF_REG_10, STACK_SAVED_V6_WORD2));
        emit_hash_mix(builder, BPF_REG_8, BPF_REG_3, 0x9e3779b1U);
        emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_3, BPF_REG_10, STACK_SAVED_V6_LAST_WORD));
        emit_hash_mix(builder, BPF_REG_8, BPF_REG_3, 0x85ebca6bU);
        emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_3, BPF_REG_10, STACK_SAVED_PORT));
        emit_hash_mix(builder, BPF_REG_8, BPF_REG_3, 0x9e3779b1U);
        emit_hash_finish(builder, BPF_REG_8, 15U);
        emit(builder, BPF_MOV32_REG(BPF_REG_9, BPF_REG_8));
        emit(builder, BPF_ALU32_IMM_OP(BPF_MUL, BPF_REG_9, 0xc2b2ae35U));
        emit_hash_finish(builder, BPF_REG_9, 13U);
    }

    emit_token_protocol(builder, protocol_from_context);
    emit_zero_region(builder, STACK_TOKEN_KEY, sizeof(struct bpf2socks_token_key));
    emit_zero_region(builder, STACK_ORIGINAL_DST, sizeof(struct bpf2socks_original_dst));

    emit(builder, BPF_ST_MEM(BPF_B, BPF_REG_10, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, family), AF_INET6));
    emit(builder, BPF_STX_MEM(BPF_B, BPF_REG_10, BPF_REG_5, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, protocol)));
    emit(builder, BPF_ST_MEM(BPF_H, BPF_REG_10, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, token_port), config->listen_port));
    emit(builder, BPF_ST_MEM(BPF_W, BPF_REG_10, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, token_addr), prefix0));
    emit(builder, BPF_ST_MEM(BPF_W, BPF_REG_10, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, token_addr) + 4, prefix1));
    if (!protocol_from_context) {
        emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_8, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, token_addr) + 8));
        emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_9, STACK_TOKEN_KEY + (int)offsetof(struct bpf2socks_token_key, token_addr) + 12));
    }

    emit(builder, BPF_ST_MEM(BPF_B, BPF_REG_10, STACK_ORIGINAL_DST + (int)offsetof(struct bpf2socks_original_dst, family), AF_INET6));
    emit(builder, BPF_STX_MEM(BPF_B, BPF_REG_10, BPF_REG_5, STACK_ORIGINAL_DST + (int)offsetof(struct bpf2socks_original_dst, protocol)));
    emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_4, BPF_REG_10, STACK_SAVED_PORT));
    emit(builder, BPF_ENDIAN_OP(BPF_REG_4, 16));
    emit(builder, BPF_STX_MEM(BPF_H, BPF_REG_10, BPF_REG_4, STACK_ORIGINAL_DST + (int)offsetof(struct bpf2socks_original_dst, port)));
    emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_4, BPF_REG_10, STACK_SAVED_V6_LAST_WORD));
    emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_1, BPF_REG_10, STACK_SAVED_V6_WORD1));
    emit(builder, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_10, STACK_SAVED_V6_WORD2));
    emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_7, STACK_ORIGINAL_DST + (int)offsetof(struct bpf2socks_original_dst, addr)));
    emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_1, STACK_ORIGINAL_DST + (int)offsetof(struct bpf2socks_original_dst, addr) + 4));
    emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_2, STACK_ORIGINAL_DST + (int)offsetof(struct bpf2socks_original_dst, addr) + 8));
    emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_4, STACK_ORIGINAL_DST + (int)offsetof(struct bpf2socks_original_dst, addr) + 12));
    bpf2socks_cgroup_connected_udp_original_flag(builder, protocol_from_context);
    emit_publish_token(
        builder,
        token_map_fd,
        !protocol_from_context,
        true,
        0U,
        drop_jumps,
        drop_jump_count);

    emit_ctx_st32(builder, offsetof(struct bpf_sock_addr, user_ip6), prefix0);
    emit_ctx_st32(builder, offsetof(struct bpf_sock_addr, user_ip6) + 4, prefix1);
    emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_6, BPF_REG_8, offsetof(struct bpf_sock_addr, user_ip6) + 8));
    emit(builder, BPF_STX_MEM(BPF_W, BPF_REG_6, BPF_REG_9, offsetof(struct bpf_sock_addr, user_ip6) + 12));
    emit_ctx_st32(builder, offsetof(struct bpf_sock_addr, user_port), htons(config->listen_port));
}
