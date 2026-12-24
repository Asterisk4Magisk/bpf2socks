// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef BPF2SOCKS_CORE_PROBE_H
#define BPF2SOCKS_CORE_PROBE_H

#include <stddef.h>

/* Verify the required splice relay before touching any BPF state. */
int bpf2socks_probe_splice(char *message, size_t message_size);

#endif
