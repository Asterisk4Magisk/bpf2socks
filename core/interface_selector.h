// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_CORE_INTERFACE_SELECTOR_H
#define BPF2SOCKS_CORE_INTERFACE_SELECTOR_H

#include <stdbool.h>

bool bpf2socks_interface_selector_valid(const char *selector);
bool bpf2socks_interface_matches_selector(const char *name, const char *selector);

#endif
