// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "bpf2socks.h"
#include "core/token.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

uint32_t bpf2socks_token_prefix_imm4(const uint8_t prefix[4]) {
    uint32_t addr_net;
    memcpy(&addr_net, prefix, sizeof(addr_net));
    return ntohl(addr_net);
}

int bpf2socks_token_prefix_parse4(const char *text, uint8_t out[4]) {
    const char *slash = strchr(text, '/');
    if (slash == NULL || strcmp(slash, "/9") != 0) {
        errno = EINVAL;
        return -1;
    }
    size_t address_length = (size_t)(slash - text);
    if (address_length == 0U || address_length >= INET_ADDRSTRLEN) {
        errno = EINVAL;
        return -1;
    }
    char address[INET_ADDRSTRLEN];
    memcpy(address, text, address_length);
    address[address_length] = '\0';
    uint8_t parsed[4];
    if (inet_pton(AF_INET, address, parsed) != 1 ||
        memcmp(parsed, (const uint8_t[]){127U, 128U, 0U, 0U}, sizeof(parsed)) != 0) {
        errno = EINVAL;
        return -1;
    }
    memcpy(out, parsed, sizeof(parsed));
    return 0;
}

int bpf2socks_token_prefix_parse6(const char *text, uint8_t out[16]) {
    char buffer[INET6_ADDRSTRLEN + 5U];
    int written = snprintf(buffer, sizeof(buffer), "%s", text);
    if (written < 0 || (size_t)written >= sizeof(buffer)) {
        errno = EINVAL;
        return -1;
    }
    char *slash = strchr(buffer, '/');
    if (slash == NULL) {
        errno = EINVAL;
        return -1;
    }
    *slash++ = '\0';
    char *end = NULL;
    errno = 0;
    unsigned long parsed_bits = strtoul(slash, &end, 10);
    if (errno != 0 || end == slash || *end != '\0' ||
        parsed_bits != BPF2SOCKS_TOKEN_IPV6_PREFIX_BITS ||
        inet_pton(AF_INET6, buffer, out) != 1) {
        errno = EINVAL;
        return -1;
    }
    memset(out + BPF2SOCKS_TOKEN_IPV6_PREFIX_BYTES, 0, 16U - BPF2SOCKS_TOKEN_IPV6_PREFIX_BYTES);
    return 0;
}

uint32_t bpf2socks_token_prefix_word6(const uint8_t prefix[16], size_t offset) {
    if (prefix == NULL || offset > 12U) return 0U;
    uint32_t value = 0U;
    memcpy(&value, prefix + offset, sizeof(value));
    return value;
}
