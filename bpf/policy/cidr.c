// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "bpf/policy/policy.h"
#include "fastpath/maps.h"
#include "bpf2socks.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *trim_line(char *line) {
    while (isspace((unsigned char)*line)) ++line;
    char *end = line + strlen(line);
    while (end > line && isspace((unsigned char)end[-1])) {
        *--end = '\0';
    }
    return line;
}

static int parse_cidr(char *line, int expected_family, void *key) {
    char *slash = strchr(line, '/');
    if (slash == NULL) return -1;
    *slash++ = '\0';
    char *end = NULL;
    errno = 0;
    unsigned long prefix = strtoul(slash, &end, 10);
    if (errno != 0 || end == slash || *end != '\0') return -1;

    if (expected_family == AF_INET) {
        if (prefix > 32UL) return -1;
        struct bpf2socks_lpm4_key *lpm = key;
        memset(lpm, 0, sizeof(*lpm));
        lpm->prefixlen = (uint32_t)prefix;
        struct in_addr addr;
        if (inet_pton(AF_INET, line, &addr) != 1) return -1;
        uint32_t mask = prefix == 0UL ? 0U : 0xffffffffU << (32UL - prefix);
        lpm->addr = htonl(ntohl(addr.s_addr) & mask);
        return 0;
    }
    if (expected_family == AF_INET6) {
        if (prefix > 128UL) return -1;
        struct bpf2socks_lpm6_key *lpm = key;
        memset(lpm, 0, sizeof(*lpm));
        lpm->prefixlen = (uint32_t)prefix;
        if (inet_pton(AF_INET6, line, lpm->addr) != 1) return -1;
        if (prefix < 128UL) {
            size_t full_bytes = (size_t)(prefix / 8UL);
            uint8_t rest_bits = (uint8_t)(prefix % 8UL);
            if (full_bytes < sizeof(lpm->addr)) {
                if (rest_bits == 0U) {
                    memset(lpm->addr + full_bytes, 0, sizeof(lpm->addr) - full_bytes);
                } else {
                    uint8_t mask = (uint8_t)(0xffU << (8U - rest_bits));
                    lpm->addr[full_bytes] &= mask;
                    memset(lpm->addr + full_bytes + 1U, 0, sizeof(lpm->addr) - full_bytes - 1U);
                }
            }
        }
        return 0;
    }
    return -1;
}

/* Both policy lists and direct files use the same CIDR and comment syntax. */
static int load_cidr_line(struct bpf2socks_cidr_writer *writer, char *line, int family) {
    char *comment = strchr(line, '#');
    if (comment != NULL) *comment = '\0';
    char *text = trim_line(line);
    if (*text == '\0') return 0;

    union {
        struct bpf2socks_lpm4_key v4;
        struct bpf2socks_lpm6_key v6;
    } key;
    if (parse_cidr(text, family, &key) < 0) return -1;
    return bpf2socks_cidr_append(writer, &key);
}

int bpf2socks_policy_load_cidr_file(int map_fd, const char *path, int expected_family) {
    if (map_fd < 0 || path == NULL || path[0] == '\0') return -1;
    FILE *file = fopen(path, "r");
    if (file == NULL) return -1;

    struct bpf2socks_cidr_writer writer;
    bpf2socks_cidr_begin(&writer, map_fd, expected_family, true);
    char line[256];
    int result = 0;
    while (fgets(line, sizeof(line), file) != NULL) {
        if (load_cidr_line(&writer, line, expected_family) < 0) {
            result = -1;
            break;
        }
    }
    if (!result) result = ferror(file) ? -1 : bpf2socks_cidr_flush(&writer);
    fclose(file);
    return result;
}

int bpf2socks_policy_load_cidr_list(
    int map_fd, const char cidrs[][BPF2SOCKS_MAX_CIDR_TEXT_LEN], size_t count, int expected_family) {
    if (map_fd < 0 || cidrs == NULL) return -1;
    struct bpf2socks_cidr_writer writer;
    bpf2socks_cidr_begin(&writer, map_fd, expected_family, false);
    for (size_t i = 0; i < count; ++i) {
        char line[BPF2SOCKS_MAX_CIDR_TEXT_LEN];
        memcpy(line, cidrs[i], sizeof(line));
        if (line[0] == '\0' || load_cidr_line(&writer, line, expected_family) < 0) return -1;
    }
    return 0;
}
