// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "bpf/runtime.h"
#include "bpf/tc/tc.h"
#include "bpf/syscall.h"
#include "bpf2socks.h"
#include "bridge/bridge.h"
#include "bridge/stats.h"
#include "bridge/udp/destroy_events.h"
#include "core/config.h"
#include "core/json.h"
#include "core/log.h"
#include "core/probe.h"
#include "core/resource_limits.h"
#include "core/stop_event.h"
#include "kern/tc_token.h"
#include "shared/cgroup_bpf.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>

#define BPF2SOCKS_FD_RUNTIME_RESERVE 32ULL
#define BPF2SOCKS_FD_SAFETY_MARGIN 256ULL
#define BPF2SOCKS_FD_PER_WORKER_TCP 3ULL
#define BPF2SOCKS_FD_PER_WORKER_TCP_IPV6 1ULL
#define BPF2SOCKS_FD_PER_WORKER_UDP 7ULL
#define BPF2SOCKS_FD_PER_WORKER_UDP_IPV6 2ULL
/* --stop waits up to 10 s for the instance to finish its own cleanup. */
#define BPF2SOCKS_STOP_WAIT_ATTEMPTS 200U
#define BPF2SOCKS_STOP_WAIT_STEP_MICROSECONDS 50000U

static void on_signal(int signo) {
    (void)signo;
    bpf2socks_stop_request();
}

static void install_signal_handlers(void) {
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = on_signal;
    sigemptyset(&action.sa_mask);
    action.sa_flags = 0;
    (void)sigaction(SIGTERM, &action, NULL);
    (void)sigaction(SIGINT, &action, NULL);
    action.sa_handler = SIG_IGN;
    (void)sigaction(SIGPIPE, &action, NULL);
}

static const char *json_bool(bool value) {
    return value ? "true" : "false";
}

static void print_probe_json(
    const char *message,
    bool splice_supported,
    bool supported,
    bool hotspot_policy) {
    printf("{\"supported\":%s,\"message\":", json_bool(supported));
    bpf2socks_json_print_string(message);
    printf(",\"capabilities\":{\"splice\":%s,\"bpf\":%s,"
        "\"reuseport\":%s,\"tcRedirect\":%s,\"hotspotPolicy\":%s}}\n",
        json_bool(splice_supported), json_bool(supported),
        json_bool(supported), json_bool(supported), json_bool(hotspot_policy));
}

static int probe_with_config(const char *path, bool dns_enhancement) {
    struct bpf2socks_runtime_config config;
    char message[256];
    if (path != NULL) {
        if (bpf2socks_config_load(path, dns_enhancement, &config) < 0) {
            print_probe_json("invalid bpf2socks config", false, false, false);
            return 1;
        }
    } else {
        bpf2socks_config_defaults(&config);
        config.listen_port = 65532U;
    }

    bool hotspot_policy = config.policy.hotspot_interface_count > 0U;
    if (bpf2socks_probe_splice(message, sizeof(message)) < 0) {
        print_probe_json(message, false, false, hotspot_policy);
        return 1;
    }
    char detail[192];
    if (bpf2socks_udp_destroy_events_probe(detail, sizeof(detail)) < 0) {
        snprintf(message, sizeof(message), "UDP socket destroy notifications are unavailable: %s", detail);
        print_probe_json(message, true, false, hotspot_policy);
        return 1;
    }
    if (bpf2socks_limits_raise_memlock() < 0) {
        snprintf(message, sizeof(message), "failed to raise memlock limit: errno=%d", errno);
        print_probe_json(message, true, false, hotspot_policy);
        return 1;
    }
    bool supported = bpf2socks_bpf_runtime_probe(&config, message, sizeof(message)) == 0;
    print_probe_json(message, true, supported, hotspot_policy);
    return supported ? 0 : 1;
}

static int cleanup_fixed_bpf_pins(const struct bpf2socks_runtime_config *config, bool cleanup_udp6) {
    /* Pins are ownership evidence until cgroup reconciliation succeeds. */
    if (asterisk_cgroup_reconcile(config->cgroup_path, config->pinned_object_dir) != 0) return -1;
    int first_error = 0;
    if (cleanup_udp6 && bpf2socks_udp6_recovery_cleanup() < 0) first_error = errno;
    static const char *const names[] = {"tc_ingress", "tc_egress", "local_addr_v4", "local_addr_v6"};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        char path[BPF2SOCKS_MAX_PATH_LEN];
        int written = snprintf(path, sizeof(path), "%s/%s", config->pinned_object_dir, names[i]);
        if (written < 0 || (size_t)written >= sizeof(path)) {
            if (!first_error) first_error = ENAMETOOLONG;
        } else if (unlink(path) < 0 && errno != ENOENT && !first_error) {
            first_error = errno;
        }
    }
    if (!first_error) return 0;
    bpf2socks_log("fixed BPF cleanup failed: errno=%d", first_error);
    errno = first_error;
    return -1;
}

static int current_open_fd_count(uint64_t *out_count) {
    if (out_count == NULL) {
        errno = EINVAL;
        return -1;
    }
    DIR *directory = opendir("/proc/self/fd");
    if (directory == NULL) return -1;
    uint64_t count = 0U;
    for (struct dirent *entry = readdir(directory); entry != NULL; entry = readdir(directory)) {
        if (entry->d_name[0] == '.') continue;
        ++count;
    }
    int close_result = closedir(directory);
    if (close_result != 0) return -1;
    *out_count = count;
    return 0;
}

static uint64_t static_fd_reserve(const struct bpf2socks_runtime_config *config, uint32_t worker_count) {
    uint64_t per_worker = BPF2SOCKS_FD_PER_WORKER_TCP + BPF2SOCKS_FD_PER_WORKER_UDP +
        4ULL * BPF2SOCKS_TCP_PIPE_POOL_CAP;
    if (bpf2socks_needs_ipv6(config)) {
        per_worker += BPF2SOCKS_FD_PER_WORKER_TCP_IPV6;
        per_worker += BPF2SOCKS_FD_PER_WORKER_UDP_IPV6;
    }
    return BPF2SOCKS_FD_RUNTIME_RESERVE + BPF2SOCKS_FD_SAFETY_MARGIN + per_worker * worker_count;
}

static int apply_nofile_session_capacity(struct bpf2socks_runtime_config *config) {
    if (config == NULL) {
        errno = EINVAL;
        return -1;
    }
    uint64_t nofile_limit = 0U;
    uint64_t open_fds = 0U;
    if (bpf2socks_limits_nofile_soft(&nofile_limit) < 0 || current_open_fd_count(&open_fds) < 0) {
        return -1;
    }
    struct bpf2socks_limits_capacity requested = {
        .worker_count = config->worker_count,
        .max_tcp_sessions = config->max_tcp_sessions,
        .max_udp_sessions = config->max_udp_sessions,
        .max_udp_bindings = config->max_udp_bindings,
    };
    for (uint32_t worker_count = requested.worker_count; worker_count > 0U; --worker_count) {
        struct bpf2socks_limits_capacity effective = requested;
        effective.worker_count = worker_count;
        uint64_t reserve_fds = open_fds + static_fd_reserve(config, worker_count);
        if (bpf2socks_limits_fit_session_capacity(
                nofile_limit,
                reserve_fds,
                &effective) != 0) {
            continue;
        }
        config->worker_count = effective.worker_count;
        config->max_tcp_sessions = effective.max_tcp_sessions;
        config->max_udp_sessions = effective.max_udp_sessions;
        config->max_udp_bindings = effective.max_udp_bindings;
        bpf2socks_log("capacity: nofile=%" PRIu64 " open=%" PRIu64 " reserve=%" PRIu64
            " workers=%u tcp=%u udp=%u bindings=%u",
            nofile_limit,
            open_fds,
            reserve_fds,
            config->worker_count,
            config->max_tcp_sessions,
            config->max_udp_sessions,
            config->max_udp_bindings);
        return 0;
    }
    errno = EMFILE;
    return -1;
}

/* flock serializes startup and cleanup. Only a signal-ready instance
 * publishes a POSIX lock on the same inode, with a kernel-owned PID. */
static int run_bridge(const struct bpf2socks_runtime_config *config,
    const struct bpf2socks_bpf_runtime *runtime, const char *pid_path, int lock_fd) {
    if (lock_fd < 0) return bpf2socks_bridge_run(config, runtime, pid_path);
    struct flock owner = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_len = 1};
    if (fcntl(lock_fd, F_SETLK, &owner) < 0) {
        bpf2socks_log("failed to publish instance owner: errno=%d", errno);
        return -1;
    }
    int result = bpf2socks_bridge_run(config, runtime, pid_path);
    owner.l_type = F_UNLCK;
    (void)fcntl(lock_fd, F_SETLK, &owner);
    return result;
}

static int start_instance(const char *path, const char *pid_path, bool dns_enhancement, int lock_fd) {
    struct bpf2socks_runtime_config config;
    if (bpf2socks_config_load(path, dns_enhancement, &config) < 0) return 2;
    if (bpf2socks_limits_raise_memlock() != 0) {
        bpf2socks_log("failed to raise memlock limit: errno=%d", errno);
        return 1;
    }
    if (bpf2socks_limits_raise_nofile(BPF2SOCKS_DEFAULT_NOFILE_LIMIT) != 0) {
        bpf2socks_log("failed to raise file descriptor limit: errno=%d", errno);
    }
    if (apply_nofile_session_capacity(&config) < 0) {
        bpf2socks_log("insufficient file descriptor capacity for sessions: errno=%d", errno);
        return 1;
    }

    char message[256];
    if (bpf2socks_probe_splice(message, sizeof(message)) < 0) {
        bpf2socks_log("splice relay is unavailable: %s", message);
        return 1;
    }
    if (bpf2socks_udp_destroy_events_probe(message, sizeof(message)) < 0) {
        bpf2socks_log("UDP socket destroy notifications are unavailable: %s", message);
        return 1;
    }

    bpf2socks_fastpath_select(&config);
    struct bpf2socks_bpf_runtime runtime;
    if (bpf2socks_bpf_runtime_start(&config, &runtime) < 0) {
        int saved_errno = errno;
        (void)cleanup_fixed_bpf_pins(&config, false);
        errno = saved_errno;
        bpf2socks_log("failed to start BPF runtime: errno=%d", errno);
        return 1;
    }
    if (bpf2socks_stop_event_init() < 0) {
        int saved_errno = errno;
        bpf2socks_bpf_runtime_stop(&runtime);
        (void)cleanup_fixed_bpf_pins(&config, false);
        errno = saved_errno;
        bpf2socks_log("failed to create stop event: errno=%d", errno);
        return 1;
    }
    install_signal_handlers();
    int result = run_bridge(&config, &runtime, pid_path, lock_fd);
    uint32_t control_key = 0U;
    struct bpf2socks_tc_runtime_control control;
    if (runtime.tc_runtime_control_map_fd >= 0 &&
        bpf2socks_bpf_map_lookup(runtime.tc_runtime_control_map_fd, &control_key, &control) == 0) {
        control.enabled = 0U;
        (void)bpf2socks_bpf_map_update(runtime.tc_runtime_control_map_fd, &control_key, &control);
    }
    if (bpf2socks_bpf_runtime_stop(&runtime) < 0) result = -1;
    bpf2socks_stop_event_close();
    if (cleanup_fixed_bpf_pins(&config, false) < 0) result = -1;
    return result == 0 ? 0 : 1;
}

static bool pid_path_disabled(const char *pid_path) {
    return strcmp(pid_path, "/dev/null") == 0;
}

/* Keep one inode across restarts. Both start and stop hold it until their
 * last pin operation, even if the other process is already waiting. */
static int open_instance_lock(const char *pid_path) {
    char lock_path[BPF2SOCKS_MAX_PATH_LEN];
    int written = snprintf(lock_path, sizeof(lock_path), "%s.lock", pid_path);
    if (written < 0 || (size_t)written >= sizeof(lock_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
}

static int start_with_config(const char *path, const char *pid_path, bool dns_enhancement) {
    if (pid_path_disabled(pid_path)) return start_instance(path, pid_path, dns_enhancement, -1);
    int lock_fd = open_instance_lock(pid_path);
    if (lock_fd < 0 || flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
        bpf2socks_log("failed to acquire instance lock: errno=%d", errno);
        if (lock_fd >= 0) close(lock_fd);
        return 1;
    }
    int result = start_instance(path, pid_path, dns_enhancement, lock_fd);
    close(lock_fd);
    return result;
}

static int stop_and_lock(int lock_fd) {
    pid_t signalled = 0;
    for (unsigned int attempt = 0U; ; ++attempt) {
        if (flock(lock_fd, LOCK_EX | LOCK_NB) == 0) return 0;
        if (errno != EWOULDBLOCK) return -1;
        if (attempt == BPF2SOCKS_STOP_WAIT_ATTEMPTS) {
            errno = ETIMEDOUT;
            return -1;
        }
        struct flock owner = {.l_type = F_RDLCK, .l_whence = SEEK_SET, .l_len = 1};
        if (fcntl(lock_fd, F_GETLK, &owner) < 0) return -1;
        if (owner.l_type == F_WRLCK && owner.l_pid > 1 && owner.l_pid != signalled) {
            if (kill(owner.l_pid, SIGTERM) == 0) signalled = owner.l_pid;
            else if (errno != ESRCH) return -1;
        }
        (void)usleep(BPF2SOCKS_STOP_WAIT_STEP_MICROSECONDS);
    }
}

static int stop_with_config(const char *path, const char *pid_path, bool dns_enhancement) {
    struct bpf2socks_runtime_config config;
    if (bpf2socks_config_load(path, dns_enhancement, &config) < 0) return 1;
    int lock_fd = -1;
    if (!pid_path_disabled(pid_path)) {
        lock_fd = open_instance_lock(pid_path);
        if (lock_fd < 0 || stop_and_lock(lock_fd) != 0) {
            bpf2socks_log("failed to stop instance safely: errno=%d", errno);
            if (lock_fd >= 0) close(lock_fd);
            return 1;
        }
    }
    int result = cleanup_fixed_bpf_pins(&config, true);
    if (lock_fd >= 0) close(lock_fd);
    return result == 0 ? 0 : 1;
}

static int stats_with_pid(const char *pid_path) {
    struct bpf2socks_bridge_stats stats;
    if (bpf2socks_bridge_stats_read(pid_path, &stats) < 0) {
        bpf2socks_log("failed to read bridge stats: errno=%d", errno);
        return 1;
    }
    bpf2socks_bridge_stats_print_json(&stats);
    return 0;
}

int main(int argc, char **argv) {
    const char *command = argc >= 2 ? argv[1] : "";
    const char *path = NULL;
    const char *pid_path = NULL;
    bool dns_enhancement = false;
    for (int i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "--dns-enhancement") == 0) dns_enhancement = true;
        if (i + 1 >= argc) continue;
        if (path == NULL && strcmp(argv[i], "--config") == 0) path = argv[i + 1];
        if (pid_path == NULL && strcmp(argv[i], "--pid") == 0) pid_path = argv[i + 1];
    }
    if (strcmp(command, "--probe") == 0) return probe_with_config(path, dns_enhancement);
    bool start = strcmp(command, "--start") == 0;
    if (start || strcmp(command, "--stop") == 0) {
        if (path == NULL || pid_path == NULL) {
            bpf2socks_log("%s requires --config FILE --pid FILE", command);
            return 2;
        }
        return start ? start_with_config(path, pid_path, dns_enhancement)
                     : stop_with_config(path, pid_path, dns_enhancement);
    }
    if (strcmp(command, "--stats") == 0) {
        if (pid_path == NULL) {
            bpf2socks_log("--stats requires --pid FILE");
            return 2;
        }
        return stats_with_pid(pid_path);
    }
    bpf2socks_log("usage: %s --probe [--config FILE] [--dns-enhancement] | --start --config FILE --pid FILE [--dns-enhancement] | --stop --config FILE --pid FILE | --stats --pid FILE", argv[0]);
    return 2;
}
