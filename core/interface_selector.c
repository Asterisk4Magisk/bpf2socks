// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "core/interface_selector.h"

#include <string.h>

// xtables counts the optional trailing '+' and the terminating NUL in IFNAMSIZ.
#define BPF2SOCKS_INTERFACE_SELECTOR_SIZE 16U

bool bpf2socks_interface_selector_valid(const char *selector) {
    if (selector == NULL) return false;
    size_t length = strnlen(selector, BPF2SOCKS_INTERFACE_SELECTOR_SIZE);
    if (length == 0U || length >= BPF2SOCKS_INTERFACE_SELECTOR_SIZE ||
        strcmp(selector, ".") == 0 || strcmp(selector, "..") == 0 ||
        strcmp(selector, "+") == 0 || strpbrk(selector, "\"'\\") != NULL) return false;
    for (size_t index = 0U; index < length; ++index) {
        unsigned char byte = (unsigned char)selector[index];
        if (byte <= ' ' || byte == 0x7fU || byte == '/') return false;
    }
    return true;
}

bool bpf2socks_interface_matches_selector(const char *name, const char *selector) {
    if (name == NULL || selector == NULL) return false;
    size_t length = strnlen(selector, BPF2SOCKS_INTERFACE_SELECTOR_SIZE);
    if (length == 0U || length >= BPF2SOCKS_INTERFACE_SELECTOR_SIZE) return false;
    return selector[length - 1U] == '+' ?
        length > 1U && strncmp(name, selector, length - 1U) == 0 : strcmp(name, selector) == 0;
}
