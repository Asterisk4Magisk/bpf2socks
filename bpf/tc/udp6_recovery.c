// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0
#include "bpf/tc/tc.h"
#include "bpf/runtime.h"
#include "core/log.h"
#include "shared/tc_udp6_recovery.h"

int bpf2socks_udp6_recovery_cleanup(void) {
    return asterisk_udp6_recovery_reconcile(true);
}

/* Only a complete, empty snapshot permits deleting the clsact we created. */
static int remove_empty_clsact(void) {
    unsigned loopback = if_nametoindex("lo"), total = 0U;
    if (!loopback) return -1;
    if (asterisk_udp6_recovery_inspect(loopback, ASTERISK_UDP6_RECOVERY_INGRESS, "", &total) < 0 ||
        asterisk_udp6_recovery_inspect(loopback, ASTERISK_UDP6_RECOVERY_EGRESS, "", &total) < 0) return -1;
    if (total) return 0;
    struct asterisk_udp6_recovery_request request;
    asterisk_udp6_recovery_request_init(&request, RTM_DELQDISC, NLM_F_ACK, loopback, TC_H_CLSACT);
    request.message.tcm_handle = TC_H_MAKE(TC_H_CLSACT, 0U);
    if (asterisk_udp6_recovery_transaction(&request) == 0 || errno == ENOENT) return 0;
    return -1;
}

int bpf2socks_udp6_recovery_stop(struct bpf2socks_bpf_runtime *runtime) {
    if (!runtime->udp6_recovery_attached && !runtime->udp6_recovery_qdisc_created) return 0;
    int result = bpf2socks_udp6_recovery_cleanup();
    if (result == 0 && runtime->udp6_recovery_qdisc_created) result = remove_empty_clsact();
    if (result < 0) bpf2socks_log("failed to clean up UDP6 recovery: errno=%d", errno);
    runtime->udp6_recovery_attached = false;
    runtime->udp6_recovery_qdisc_created = false;
    return result;
}

int bpf2socks_udp6_recovery_start(struct bpf2socks_bpf_runtime *runtime) {
    if (runtime->udp6_recover_prog_fd < 0) return 0;
    unsigned loopback = if_nametoindex("lo"), total = 0U;
    if (loopback == 0U) return -1;
    int ingress = asterisk_udp6_recovery_inspect(loopback, ASTERISK_UDP6_RECOVERY_INGRESS, "b2s_u6_recover", &total);
    if (ingress < 0) return -1;
    int egress = asterisk_udp6_recovery_inspect(loopback, ASTERISK_UDP6_RECOVERY_EGRESS, "b2s_u6_record", &total);
    if (egress < 0) return -1;
    if (ingress == 2 || egress == 2) { errno = EEXIST; return -1; }
    if ((ingress == 1 || egress == 1) && bpf2socks_udp6_recovery_cleanup() < 0) return -1;
    struct asterisk_udp6_recovery_request request;
    asterisk_udp6_recovery_request_init(&request, RTM_NEWQDISC, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, loopback, TC_H_CLSACT);
    request.message.tcm_handle = TC_H_MAKE(TC_H_CLSACT, 0U);
    (void)asterisk_udp6_recovery_attribute(&request, TCA_KIND, "clsact", 7U);
    if (asterisk_udp6_recovery_transaction(&request) == 0) runtime->udp6_recovery_qdisc_created = true;
    else if (errno != EEXIST) return -1;
    runtime->udp6_recovery_attached = true;
    if (asterisk_udp6_recovery_filter_change(loopback, ASTERISK_UDP6_RECOVERY_EGRESS, runtime->udp6_record_prog_fd, false) < 0 ||
        asterisk_udp6_recovery_filter_change(loopback, ASTERISK_UDP6_RECOVERY_INGRESS, runtime->udp6_recover_prog_fd, false) < 0) {
        int saved = errno; bpf2socks_udp6_recovery_stop(runtime); errno = saved; return -1;
    }
    return 0;
}
