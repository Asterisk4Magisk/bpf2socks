// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "bpf/runtime.h"
#include "bpf/cgroup/program.h"
#include "bpf/policy/policy.h"
#include "bpf/reuseport.h"
#include "bpf/tc/tc.h"
#include "fastpath/maps.h"
#include "bpf/syscall.h"
#include "bpf2socks.h"
#include "core/log.h"
#include "core/util.h"
#include "kern/tc_token.h"
#include "shared/cgroup_bpf.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* BPF runtime lifecycle: maps, policy loading, program attachment, probing and teardown. */

/* Probes load the same programs, but only attach no-ops for hooks that redirect traffic. */
static const struct {
    enum bpf_attach_type type;
    const char *name;
    const char *mapped_name;
    const char *probe_name;
    const char *label;
} hooks[] = {
    {BPF_CGROUP_INET4_CONNECT, "b2s_conn4", NULL,         "b2s_pconn4", "connect4"},
    {BPF_CGROUP_UDP4_SENDMSG,  "b2s_udp4",  NULL,         "b2s_pudp4",  "udp4 sendmsg"},
    {BPF_CGROUP_UDP4_RECVMSG,  "b2s_urcv4", NULL,         NULL,         "udp4 recvmsg"},
    {BPF_CGROUP_INET6_CONNECT, "b2s_conn6", "b2s_c6v4m",  "b2s_pconn6", "connect6"},
    {BPF_CGROUP_UDP6_SENDMSG,  "b2s_udp6",  "b2s_u6v4m",  "b2s_pudp6",  "udp6 sendmsg"},
    {BPF_CGROUP_UDP6_RECVMSG,  "b2s_urcv6", "b2s_ur6v4m", NULL,         "udp6 recvmsg"},
};
_Static_assert(BPF2SOCKS_ARRAY_SIZE(hooks) == BPF2SOCKS_CGROUP_HOOK_COUNT, "cgroup hook count");

static void init_runtime(struct bpf2socks_bpf_runtime *runtime) {
    memset(runtime, -1, sizeof(*runtime));
    runtime->attached_count = 0U;
    runtime->interfaces = NULL;
    runtime->networks = NULL;
    runtime->udp6_recovery_attached = false;
    runtime->udp6_recovery_qdisc_created = false;
}

static uint32_t uid_map_max_entries(const struct bpf2socks_policy_config *policy) {
    size_t count = policy->uid_count + policy->bypass_uid_count;
    return count < 16U ? 16U : (uint32_t)count;
}

static bool uid_map_required(const struct bpf2socks_policy_config *policy) {
    return policy->mode != BPF2SOCKS_MODE_GLOBAL ||
        policy->bypass_uid_count > bpf2socks_cgroup_prog_inline_bypass_uid_count(policy);
}

static int create_token_map(uint32_t max_entries) {
    return bpf2socks_bpf_map_create(
        BPF_MAP_TYPE_LRU_HASH,
        sizeof(struct bpf2socks_token_key),
        sizeof(struct bpf2socks_original_dst),
        max_entries,
        0U);
}

static int create_peer_map(uint32_t max_entries) {
    return bpf2socks_bpf_map_create(
        BPF_MAP_TYPE_LRU_HASH,
        sizeof(struct bpf2socks_udp_peer_key),
        sizeof(struct bpf2socks_udp_peer_value),
        max_entries,
        0U);
}

/* netId -> present; BPF2SOCKS_DEFAULT_NETWORK_READY_KEY marks the set as known. */
static int create_default_network_map(void) {
    return bpf2socks_bpf_map_create(
        BPF_MAP_TYPE_HASH,
        sizeof(uint32_t),
        sizeof(uint8_t),
        BPF2SOCKS_MAX_DEFAULT_NETWORK_MAP_ENTRIES,
        0U);
}

static int create_lpm4_map(uint32_t max_entries) {
    return bpf2socks_bpf_map_create(
        BPF_MAP_TYPE_LPM_TRIE,
        sizeof(struct bpf2socks_lpm4_key),
        sizeof(uint8_t),
        max_entries,
        BPF_F_NO_PREALLOC);
}

static int create_lpm6_map(uint32_t max_entries) {
    return bpf2socks_bpf_map_create(
        BPF_MAP_TYPE_LPM_TRIE,
        sizeof(struct bpf2socks_lpm6_key),
        sizeof(uint8_t),
        max_entries,
        BPF_F_NO_PREALLOC);
}

static int pin_local_address_map(
    const struct bpf2socks_runtime_config *config,
    int map_fd,
    const char *name) {
    char path[BPF2SOCKS_MAX_PATH_LEN];
    size_t directory_length = strlen(config->pinned_object_dir);
    const char *separator = directory_length > 0U && config->pinned_object_dir[directory_length - 1U] == '/' ? "" : "/";
    int written = snprintf(path, sizeof(path), "%s%s%s", config->pinned_object_dir, separator, name);
    if (written < 0 || (size_t)written >= sizeof(path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return bpf2socks_bpf_obj_pin(map_fd, path);
}

/* Retry while the exact program and cgroup descriptors are still owned.
 * A transient detach failure must not leave an untracked ALLOW_MULTI hook. */
static int detach_owned(int cgroup_fd, int prog_fd, enum bpf_attach_type type) {
    for (unsigned int attempt = 0; attempt < 2; ++attempt) {
        if (bpf2socks_bpf_prog_detach(cgroup_fd, prog_fd, type) == 0) return 0;
        /* Ownership was lost and its restoration record was retired. */
        if (errno == ESTALE) break;
    }
    bpf2socks_log("BPF hook %u cleanup failed: errno=%d", (unsigned)type, errno);
    return -1;
}

/* GETPEERNAME hooks arrived after UDP SENDMSG/RECVMSG. Keep older kernels
 * usable, but only treat an unsupported no-op hook as optional: a failure in
 * our real program on a supported hook must still fail startup/probing. */
static int attach_getpeername_prog(
    const struct bpf2socks_runtime_config *config,
    struct bpf2socks_bpf_runtime *runtime,
    bool ipv6,
    bool live) {
    int cgroup_fd = runtime->cgroup_fd;
    int *prog_fd = ipv6 ? &runtime->udp6_getpeername_prog_fd : &runtime->udp4_getpeername_prog_fd;
    enum bpf_attach_type type = ipv6 ? BPF_CGROUP_INET6_GETPEERNAME : BPF_CGROUP_INET4_GETPEERNAME;
    int capability_fd = bpf2socks_cgroup_prog_load_noop(type, ipv6 ? "b2s_ppeer6" : "b2s_ppeer4");
    if (live && capability_fd >= 0 && asterisk_cgroup_pin(capability_fd, config->pinned_object_dir) != 0) {
        bpf2socks_close_fd(&capability_fd);
        return -1;
    }
    int result = capability_fd < 0 ? -1 : bpf2socks_bpf_prog_attach(cgroup_fd, capability_fd, type);
    int saved_errno = errno;
    if (result == 0 && detach_owned(cgroup_fd, capability_fd, type) != 0) {
        bpf2socks_close_fd(&capability_fd);
        return -1;
    }
    if (live && capability_fd >= 0) {
        char path[BPF2SOCKS_MAX_PATH_LEN];
        if (asterisk_cgroup_path(path, sizeof(path), config->pinned_object_dir,
                ipv6 ? "cgroup_peer_cap6" : "cgroup_peer_cap4") != 0 ||
            (unlink(path) != 0 && errno != ENOENT)) {
            bpf2socks_close_fd(&capability_fd);
            return -1;
        }
    }
    bpf2socks_close_fd(&capability_fd);
    if (result < 0) {
        errno = saved_errno;
        if (errno != EINVAL && errno != EOPNOTSUPP) return -1;
        if (live) bpf2socks_log("cgroup UDP%d getpeername is unavailable; peer address translation disabled: errno=%d", ipv6 ? 6 : 4, errno);
        return 0;
    }
    *prog_fd = bpf2socks_cgroup_prog_build(config, runtime, type, ipv6 ? "b2s_upeer6" : "b2s_upeer4", live);
    if (*prog_fd < 0) return -1;
    if ((live && asterisk_cgroup_pin(*prog_fd, config->pinned_object_dir) != 0) ||
        bpf2socks_bpf_prog_attach(cgroup_fd, *prog_fd, type) != 0) {
        int saved = errno;
        bpf2socks_close_fd(prog_fd);
        errno = saved;
        return -1;
    }
    return 0;
}

/* TC references every CIDR map, even when the configured list is empty.
 * The probe uses small maps and never publishes them. */
static const char *create_policy_maps(
    const struct bpf2socks_runtime_config *config,
    struct bpf2socks_bpf_runtime *runtime,
    bool probe) {
    const struct bpf2socks_policy_config *policy = &config->policy;
    uint32_t cidr_entries = probe ? BPF2SOCKS_PROBE_MAP_ENTRIES : BPF2SOCKS_MAX_CIDR_MAP_ENTRIES;
    uint32_t direct_entries = probe ? BPF2SOCKS_PROBE_MAP_ENTRIES : BPF2SOCKS_MAX_DIRECT_CIDR_MAP_ENTRIES;
    if (uid_map_required(policy)) {
        uint32_t uid_entries = probe ? BPF2SOCKS_PROBE_MAP_ENTRIES : uid_map_max_entries(policy);
        runtime->uid_map_fd = bpf2socks_bpf_map_create(
            BPF_MAP_TYPE_HASH,
            sizeof(uint32_t),
            sizeof(uint32_t),
            uid_entries,
            0U);
        if (runtime->uid_map_fd < 0) return "create uid map";
    }
    runtime->proxy_cidr4_map_fd = create_lpm4_map(cidr_entries);
    if (runtime->proxy_cidr4_map_fd < 0) return "create proxy cidr4 map";
    runtime->bypass_private_cidr4_map_fd = create_lpm4_map(cidr_entries);
    if (runtime->bypass_private_cidr4_map_fd < 0) return "create bypass private cidr4 map";
    runtime->local_interface_cidr4_map_fd = create_lpm4_map(cidr_entries);
    if (runtime->local_interface_cidr4_map_fd < 0) return "create local interface cidr4 map";
    if (!probe && pin_local_address_map(config, runtime->local_interface_cidr4_map_fd, "local_addr_v4") < 0) {
        return "pin local address v4 map";
    }
    runtime->direct_cidr4_map_fd = create_lpm4_map(direct_entries);
    if (runtime->direct_cidr4_map_fd < 0) return "create direct cidr4 map";
    runtime->token_map_fd = create_token_map(probe ? BPF2SOCKS_PROBE_MAP_ENTRIES : BPF2SOCKS_MAX_TOKEN_MAP_ENTRIES);
    if (runtime->token_map_fd < 0) return "create token map";
    runtime->udp_peer_map_fd = create_peer_map(probe ? BPF2SOCKS_PROBE_MAP_ENTRIES : BPF2SOCKS_MAX_UDP_PEER_MAP_ENTRIES);
    if (runtime->udp_peer_map_fd < 0) return "create udp peer map";
    runtime->tcp_peer_map_fd = create_peer_map(probe ? BPF2SOCKS_PROBE_MAP_ENTRIES : BPF2SOCKS_MAX_TCP_PEER_MAP_ENTRIES);
    if (runtime->tcp_peer_map_fd < 0) return "create tcp peer map";
    runtime->default_network_map_fd = create_default_network_map();
    if (runtime->default_network_map_fd < 0) return "create default network map";
    runtime->proxy_cidr6_map_fd = create_lpm6_map(cidr_entries);
    if (runtime->proxy_cidr6_map_fd < 0) return "create proxy cidr6 map";
    runtime->bypass_private_cidr6_map_fd = create_lpm6_map(cidr_entries);
    if (runtime->bypass_private_cidr6_map_fd < 0) return "create bypass private cidr6 map";
    runtime->local_interface_cidr6_map_fd = create_lpm6_map(cidr_entries);
    if (runtime->local_interface_cidr6_map_fd < 0) return "create local interface cidr6 map";
    if (!probe && pin_local_address_map(config, runtime->local_interface_cidr6_map_fd, "local_addr_v6") < 0) {
        return "pin local address v6 map";
    }
    runtime->direct_cidr6_map_fd = create_lpm6_map(direct_entries);
    if (runtime->direct_cidr6_map_fd < 0) return "create direct cidr6 map";
    if (policy->ignored_interface_count > 0U) {
        runtime->ignored_ifindex_map_fd = bpf2socks_bpf_map_create(
            BPF_MAP_TYPE_HASH,
            sizeof(uint32_t),
            sizeof(uint8_t),
            probe ? BPF2SOCKS_PROBE_MAP_ENTRIES : BPF2SOCKS_MAX_INTERFACES,
            0U);
        if (runtime->ignored_ifindex_map_fd < 0) return "create ignored ifindex map";
        runtime->ignored_route_cidr4_map_fd = create_lpm4_map(cidr_entries);
        if (runtime->ignored_route_cidr4_map_fd < 0) return "create ignored route cidr4 map";
        if (policy->enable_ipv6) {
            runtime->ignored_route_cidr6_map_fd = create_lpm6_map(cidr_entries);
            if (runtime->ignored_route_cidr6_map_fd < 0) return "create ignored route cidr6 map";
        }
    }
    return NULL;
}

static int create_reuseport_map(void) {
    return bpf2socks_bpf_map_create(BPF_MAP_TYPE_REUSEPORT_SOCKARRAY,
        sizeof(uint32_t), sizeof(uint32_t), BPF2SOCKS_MAX_WORKER_COUNT, 0U);
}

static const char *create_bridge_maps(struct bpf2socks_bpf_runtime *runtime, bool probe) {
    uint32_t token_entries = probe ? BPF2SOCKS_PROBE_MAP_ENTRIES : BPF2SOCKS_MAX_TOKEN_MAP_ENTRIES;
    runtime->tc_runtime_control_map_fd = bpf2socks_bpf_map_create(
        BPF_MAP_TYPE_ARRAY,
        sizeof(uint32_t),
        sizeof(struct bpf2socks_tc_runtime_control),
        1U,
        0U);
    if (runtime->tc_runtime_control_map_fd < 0) return "create TC runtime control map";
    runtime->tc_original_to_token_map_fd = bpf2socks_bpf_map_create(
        BPF_MAP_TYPE_LRU_HASH,
        sizeof(struct bpf2socks_tc_original_key),
        sizeof(struct bpf2socks_tc_token_value),
        token_entries,
        0U);
    if (runtime->tc_original_to_token_map_fd < 0) return "create TC original token map";
    runtime->tc_token_to_original_map_fd = bpf2socks_bpf_map_create(
        BPF_MAP_TYPE_LRU_HASH,
        sizeof(struct bpf2socks_tc_reverse_key),
        sizeof(struct bpf2socks_tc_original_value),
        token_entries,
        0U);
    if (runtime->tc_token_to_original_map_fd < 0) return "create TC reverse token map";
    runtime->tc_scratch_map_fd = bpf2socks_bpf_map_create(
        BPF_MAP_TYPE_PERCPU_ARRAY,
        sizeof(uint32_t),
        BPF2SOCKS_TC_SCRATCH_ABI_SIZE,
        1U,
        0U);
    if (runtime->tc_scratch_map_fd < 0) return "create TC scratch map";
    runtime->tc_fragment_map_fd = bpf2socks_bpf_map_create(
        BPF_MAP_TYPE_LRU_HASH,
        sizeof(struct bpf2socks_tc_fragment_key),
        sizeof(struct bpf2socks_tc_fragment_value),
        probe ? BPF2SOCKS_PROBE_MAP_ENTRIES : BPF2SOCKS_TC_FRAGMENT_MAP_ENTRIES,
        0U);
    if (runtime->tc_fragment_map_fd < 0) return "create TC fragment map";
    runtime->reuseport_tcp4_map_fd = create_reuseport_map();
    if (runtime->reuseport_tcp4_map_fd < 0) return "create reuseport maps";
    runtime->reuseport_udp4_map_fd = create_reuseport_map();
    if (runtime->reuseport_udp4_map_fd < 0) return "create reuseport maps";
    runtime->reuseport_tcp6_map_fd = create_reuseport_map();
    if (runtime->reuseport_tcp6_map_fd < 0) return "create reuseport maps";
    runtime->reuseport_udp6_map_fd = create_reuseport_map();
    if (runtime->reuseport_udp6_map_fd < 0) return "create reuseport maps";
    return NULL;
}

static const char *load_cgroup_programs(
    const struct bpf2socks_runtime_config *config,
    struct bpf2socks_bpf_runtime *runtime,
    bool live) {
    for (size_t i = 0; i < BPF2SOCKS_ARRAY_SIZE(hooks); ++i) {
        const char *name = !bpf2socks_needs_ipv6(config) && hooks[i].mapped_name != NULL
            ? hooks[i].mapped_name : hooks[i].name;
        runtime->cgroup_prog_fds[i] = bpf2socks_cgroup_prog_build(config, runtime, hooks[i].type, name, live);
        if (runtime->cgroup_prog_fds[i] < 0) return hooks[i].label;
    }
    return NULL;
}

int bpf2socks_bpf_runtime_probe(
    const struct bpf2socks_runtime_config *config,
    char *message,
    size_t message_size) {
    struct bpf2socks_bpf_runtime probe;
    init_runtime(&probe);
    int noops[BPF2SOCKS_CGROUP_HOOK_COUNT];
    memset(noops, -1, sizeof(noops));
    int result = -1;

    if (create_policy_maps(config, &probe, true) != NULL) {
        snprintf(message, message_size, "required bpf maps are unavailable: errno=%d", errno);
        goto done;
    }
    /* Every bridge registers reuseport sockets and publishes TC pins, even
     * without a hotspot. Load the real programs with private, small maps. */
    const char *stage = create_bridge_maps(&probe, true);
    if (stage != NULL) {
        snprintf(message, message_size, "%s failed: errno=%d", stage, errno);
        goto done;
    }
    if (bpf2socks_bpf_object_load_tc_programs(config, &probe, true) < 0) {
        snprintf(message, message_size, "TC/reuseport programs cannot be loaded: errno=%d", errno);
        goto done;
    }
    if (bpf2socks_reuseport_probe(&probe) < 0) {
        snprintf(message, message_size, "reuseport registration failed: errno=%d", errno);
        goto done;
    }
    const char *failed_hook = load_cgroup_programs(config, &probe, false);
    if (failed_hook != NULL) {
        snprintf(message, message_size, "cgroup %s program cannot be loaded: errno=%d", failed_hook, errno);
        goto done;
    }
    probe.cgroup_fd = open(config->cgroup_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (probe.cgroup_fd < 0) {
        snprintf(message, message_size, "cgroup path cannot be opened: errno=%d", errno);
        goto done;
    }
    for (size_t i = 0; i < BPF2SOCKS_ARRAY_SIZE(hooks); ++i) {
        if (hooks[i].probe_name == NULL) continue;
        noops[i] = bpf2socks_cgroup_prog_load_noop(hooks[i].type, hooks[i].probe_name);
        if (noops[i] < 0) {
            snprintf(message, message_size, "cgroup probe program cannot be loaded: errno=%d", errno);
            goto done;
        }
    }
    for (size_t i = 0; i < BPF2SOCKS_ARRAY_SIZE(hooks); ++i) {
        int fd = noops[i] >= 0 ? noops[i] : probe.cgroup_prog_fds[i];
        if (bpf2socks_bpf_prog_attach(probe.cgroup_fd, fd, hooks[i].type) < 0) {
            snprintf(message, message_size, "cgroup %s attach is unavailable: errno=%d", hooks[i].label, errno);
            goto done;
        }
        if (detach_owned(probe.cgroup_fd, fd, hooks[i].type) < 0) {
            snprintf(message, message_size, "cgroup %s probe cleanup failed: errno=%d", hooks[i].label, errno);
            goto done;
        }
    }
    if (attach_getpeername_prog(config, &probe, false, false) < 0 ||
        attach_getpeername_prog(config, &probe, true, false) < 0) {
        snprintf(message, message_size, "cgroup udp getpeername program unavailable: errno=%d", errno);
        goto done;
    }
    snprintf(message, message_size, "ok");
    result = 0;

done:
    /* A pending exclusive-hook restore may still reference a no-op program. */
    if (bpf2socks_bpf_runtime_stop(&probe) < 0) {
        snprintf(message, message_size, "cgroup probe cleanup failed");
        result = -1;
    }
    for (size_t i = 0; i < BPF2SOCKS_ARRAY_SIZE(noops); ++i) bpf2socks_close_fd(&noops[i]);
    return result;
}

static const char *load_policy(
    const struct bpf2socks_policy_config *policy,
    const struct bpf2socks_bpf_runtime *runtime) {
    if (runtime->uid_map_fd >= 0 && bpf2socks_write_uids(runtime->uid_map_fd, policy) < 0) {
        return "load uid map";
    }
    if (bpf2socks_policy_load_cidr_list(
            runtime->proxy_cidr4_map_fd, policy->proxy_private_cidrs_v4,
            policy->proxy_private_cidr_v4_count, AF_INET) < 0) {
        return "load proxy cidr4 map";
    }
    if (bpf2socks_policy_load_cidr_list(
            runtime->bypass_private_cidr4_map_fd, policy->bypass_private_cidrs_v4,
            policy->bypass_private_cidr_v4_count, AF_INET) < 0) {
        return "load bypass private cidr4 map";
    }
    if (policy->bypass_direct_cidrs &&
        bpf2socks_policy_load_cidr_file(runtime->direct_cidr4_map_fd, policy->direct_cidr_path_v4, AF_INET) < 0) {
        return "load direct cidr4 map";
    }
    if (!policy->enable_ipv6) return NULL;
    if (bpf2socks_policy_load_cidr_list(
            runtime->proxy_cidr6_map_fd, policy->proxy_private_cidrs_v6,
            policy->proxy_private_cidr_v6_count, AF_INET6) < 0) {
        return "load proxy cidr6 map";
    }
    if (bpf2socks_policy_load_cidr_list(
            runtime->bypass_private_cidr6_map_fd, policy->bypass_private_cidrs_v6,
            policy->bypass_private_cidr_v6_count, AF_INET6) < 0) {
        return "load bypass private cidr6 map";
    }
    if (policy->bypass_direct_cidrs &&
        bpf2socks_policy_load_cidr_file(runtime->direct_cidr6_map_fd, policy->direct_cidr_path_v6, AF_INET6) < 0) {
        return "load direct cidr6 map";
    }
    return NULL;
}

int bpf2socks_bpf_runtime_start(
    const struct bpf2socks_runtime_config *config,
    struct bpf2socks_bpf_runtime *runtime) {
    if (runtime == NULL || config == NULL) {
        errno = EINVAL;
        return -1;
    }
    init_runtime(runtime);
    const struct bpf2socks_policy_config *policy = &config->policy;
    char detail[64];
    int saved_errno;
    const char *stage = create_policy_maps(config, runtime, false);
    if (stage != NULL) goto fail;
    stage = create_bridge_maps(runtime, false);
    if (stage != NULL) goto fail;
    stage = load_policy(policy, runtime);
    if (stage != NULL) goto fail;

    uint32_t control_key = 0U;
    struct bpf2socks_tc_runtime_control control;
    memset(&control, 0, sizeof(control));
    control.enabled = BPF2SOCKS_TC_RUNTIME_ENABLED;
    control.generation = 1U;
    control.bridge_port = config->listen_port;
    if (policy->enable_ipv6) control.flags |= BPF2SOCKS_TC_RUNTIME_IPV6;
    if (policy->enable_dns_hijack) control.flags |= BPF2SOCKS_TC_RUNTIME_DNS_HIJACK;
    if (policy->bypass_direct_cidrs) control.flags |= BPF2SOCKS_TC_RUNTIME_BYPASS_DIRECT;
    memcpy(control.token_ipv4_prefix, config->token_ipv4_prefix, sizeof(control.token_ipv4_prefix));
    memcpy(control.token_ipv6_prefix, config->token_ipv6_prefix, sizeof(control.token_ipv6_prefix));
    control.worker_count = config->worker_count;
    stage = "initialize TC runtime control";
    if (bpf2socks_bpf_map_update(runtime->tc_runtime_control_map_fd, &control_key, &control) < 0) {
        goto fail;
    }
    stage = "load embedded TC programs";
    if (bpf2socks_bpf_object_load_tc_programs(config, runtime, false) < 0) {
        goto fail;
    }

    runtime->cgroup_fd = open(config->cgroup_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (runtime->cgroup_fd < 0) {
        stage = "open cgroup";
        goto fail;
    }
    if (asterisk_cgroup_reconcile(config->cgroup_path, config->pinned_object_dir) < 0) {
        stage = "detach previous cgroup programs";
        goto fail;
    }
    const char *failed_hook = load_cgroup_programs(config, runtime, true);
    if (failed_hook != NULL) {
        snprintf(detail, sizeof(detail), "load cgroup %s", failed_hook);
        stage = detail;
        goto fail;
    }
    if (bpf2socks_udp6_recovery_start(runtime) < 0) {
        stage = "attach UDP6 recovery";
        goto fail;
    }
    if (bpf2socks_interface_policy_start(policy, runtime) < 0) {
        stage = "start interface policy";
        goto fail;
    }
    stage = "initialize default network selection";
    if (bpf2socks_network_selection_start(runtime) < 0) goto fail;
    stage = "pin cgroup program identity";
    for (size_t i = 0; i < BPF2SOCKS_ARRAY_SIZE(hooks); ++i) {
        if (asterisk_cgroup_pin(runtime->cgroup_prog_fds[i], config->pinned_object_dir) != 0) goto fail;
    }
    for (size_t i = 0; i < BPF2SOCKS_ARRAY_SIZE(hooks); ++i) {
        if (bpf2socks_bpf_prog_attach(runtime->cgroup_fd, runtime->cgroup_prog_fds[i], hooks[i].type) < 0) {
            snprintf(detail, sizeof(detail), "attach %s", hooks[i].label);
            stage = detail;
            goto fail;
        }
        ++runtime->attached_count;
    }
    stage = "attach udp getpeername";
    if (attach_getpeername_prog(config, runtime, false, true) < 0 ||
        attach_getpeername_prog(config, runtime, true, true) < 0) goto fail;
    return 0;

fail:
    saved_errno = errno;
    bpf2socks_log("failed to start BPF runtime at stage '%s': errno=%d", stage, saved_errno);
    bpf2socks_bpf_runtime_stop(runtime);
    errno = saved_errno;
    return -1;
}

int bpf2socks_bpf_runtime_stop(struct bpf2socks_bpf_runtime *runtime) {
    if (runtime == NULL) return 0;
    int result = 0;
    bpf2socks_interface_policy_stop(runtime);
    bpf2socks_network_selection_stop(runtime);
    if (bpf2socks_udp6_recovery_stop(runtime) < 0) result = -1;
    bpf2socks_close_fd(&runtime->udp6_record_prog_fd);
    bpf2socks_close_fd(&runtime->udp6_recover_prog_fd);
    bpf2socks_close_fd(&runtime->udp6_recovery_map_fd);
    if (runtime->cgroup_fd >= 0) {
        if (runtime->udp4_getpeername_prog_fd >= 0 &&
            detach_owned(runtime->cgroup_fd, runtime->udp4_getpeername_prog_fd, BPF_CGROUP_INET4_GETPEERNAME) < 0)
            result = -1;
        if (runtime->udp6_getpeername_prog_fd >= 0 &&
            detach_owned(runtime->cgroup_fd, runtime->udp6_getpeername_prog_fd, BPF_CGROUP_INET6_GETPEERNAME) < 0)
            result = -1;
        /* Only completed attachments belong to this start, even on partial failure. */
        while (runtime->attached_count > 0U) {
            size_t i = --runtime->attached_count;
            if (detach_owned(runtime->cgroup_fd, runtime->cgroup_prog_fds[i], hooks[i].type) < 0) result = -1;
        }
    }
    if (bpf2socks_bpf_cgroup_restore(runtime->cgroup_fd) < 0) result = -1;
    bpf2socks_close_fd(&runtime->reuseport_prog_fd);
    bpf2socks_close_fd(&runtime->tc_egress_prog_fd);
    bpf2socks_close_fd(&runtime->tc_ingress_prog_fd);
    bpf2socks_close_fd(&runtime->reuseport_udp6_map_fd);
    bpf2socks_close_fd(&runtime->reuseport_tcp6_map_fd);
    bpf2socks_close_fd(&runtime->reuseport_udp4_map_fd);
    bpf2socks_close_fd(&runtime->reuseport_tcp4_map_fd);
    bpf2socks_close_fd(&runtime->tc_fragment_map_fd);
    bpf2socks_close_fd(&runtime->tc_scratch_map_fd);
    bpf2socks_close_fd(&runtime->tc_token_to_original_map_fd);
    bpf2socks_close_fd(&runtime->tc_original_to_token_map_fd);
    bpf2socks_close_fd(&runtime->tc_runtime_control_map_fd);
    bpf2socks_close_fd(&runtime->udp4_getpeername_prog_fd);
    bpf2socks_close_fd(&runtime->udp6_getpeername_prog_fd);
    for (size_t i = 0; i < BPF2SOCKS_ARRAY_SIZE(hooks); ++i) {
        bpf2socks_close_fd(&runtime->cgroup_prog_fds[i]);
    }
    bpf2socks_close_fd(&runtime->udp_peer_map_fd);
    bpf2socks_close_fd(&runtime->tcp_peer_map_fd);
    bpf2socks_close_fd(&runtime->default_network_map_fd);
    bpf2socks_close_fd(&runtime->token_map_fd);
    bpf2socks_close_fd(&runtime->direct_cidr6_map_fd);
    bpf2socks_close_fd(&runtime->local_interface_cidr6_map_fd);
    bpf2socks_close_fd(&runtime->bypass_private_cidr6_map_fd);
    bpf2socks_close_fd(&runtime->proxy_cidr6_map_fd);
    bpf2socks_close_fd(&runtime->ignored_route_cidr6_map_fd);
    bpf2socks_close_fd(&runtime->ignored_route_cidr4_map_fd);
    bpf2socks_close_fd(&runtime->ignored_ifindex_map_fd);
    bpf2socks_close_fd(&runtime->direct_cidr4_map_fd);
    bpf2socks_close_fd(&runtime->local_interface_cidr4_map_fd);
    bpf2socks_close_fd(&runtime->bypass_private_cidr4_map_fd);
    bpf2socks_close_fd(&runtime->proxy_cidr4_map_fd);
    bpf2socks_close_fd(&runtime->uid_map_fd);
    bpf2socks_close_fd(&runtime->cgroup_fd);
    return result;
}
