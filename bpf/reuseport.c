// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "bpf/reuseport.h"
#include "bpf/syscall.h"

#include <errno.h>
#include <stdint.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

static int register_socket(int map_fd, uint32_t worker_id, int socket_fd) {
    if (socket_fd < 0) return 0;
    if (map_fd < 0 || bpf2socks_bpf_map_update(map_fd, &worker_id, &socket_fd) < 0) {
        errno = map_fd < 0 ? EBADF : errno;
        return -1;
    }
    return 0;
}

static int attach_group(int socket_fd, int program_fd) {
    if (socket_fd < 0) return 0;
    if (program_fd < 0) {
        errno = EBADF;
        return -1;
    }
    return setsockopt(
        socket_fd,
        SOL_SOCKET,
        SO_ATTACH_REUSEPORT_EBPF,
        &program_fd,
        sizeof(program_fd));
}

/* Exercise map registration and SO_ATTACH_REUSEPORT_EBPF on an isolated
 * group. The probe owns the maps and never binds the configured port. */
int bpf2socks_reuseport_probe(const struct bpf2socks_bpf_runtime *runtime) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int result = -1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) == 0 &&
        bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        result = bpf2socks_reuseport_register_worker(runtime, 0U, -1, fd, -1, -1);
    }
    int saved = errno;
    close(fd);
    errno = saved;
    return result;
}

int bpf2socks_reuseport_register_worker(
    const struct bpf2socks_bpf_runtime *runtime,
    uint32_t worker_id,
    int tcp4_fd,
    int udp4_fd,
    int tcp6_fd,
    int udp6_fd) {
    if (runtime == NULL ||
        register_socket(runtime->reuseport_tcp4_map_fd, worker_id, tcp4_fd) < 0 ||
        register_socket(runtime->reuseport_udp4_map_fd, worker_id, udp4_fd) < 0 ||
        register_socket(runtime->reuseport_tcp6_map_fd, worker_id, tcp6_fd) < 0 ||
        register_socket(runtime->reuseport_udp6_map_fd, worker_id, udp6_fd) < 0) {
        return -1;
    }
    if (worker_id != 0U) return 0;
    if (attach_group(tcp4_fd, runtime->reuseport_prog_fd) < 0 ||
        attach_group(udp4_fd, runtime->reuseport_prog_fd) < 0 ||
        attach_group(tcp6_fd, runtime->reuseport_prog_fd) < 0 ||
        attach_group(udp6_fd, runtime->reuseport_prog_fd) < 0) {
        return -1;
    }
    return 0;
}
