// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#define _GNU_SOURCE

#include "bridge/internal.h"
#include "bridge/udp/associate.h"
#include "bridge/udp/budget.h"
#include "bridge/udp/destroy_events.h"
#include "bridge/udp/dns/channel.h"
#include "bridge/udp/dns/relay.h"
#include "bridge/udp/dns/table.h"
#include "bridge/udp/events.h"
#include "bridge/udp/packet.h"
#include "bridge/udp/relay.h"
#include "bridge/udp/release.h"
#include "bridge/udp/reply/binding.h"
#include "bridge/udp/reply/downlink.h"
#include "bridge/udp/reply/index.h"
#include "bridge/udp/reply/queue.h"
#include "bridge/udp/session.h"
#include "bridge/udp/state.h"
#include "core/log.h"
#include "core/stop_event.h"
#include "core/util.h"
#include "fastpath/uring/uring.h"

#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

static void free_state(struct bpf2socks_udp_state *state);

static int init_state(struct bpf2socks_udp_state *state, struct bpf2socks_bridge_worker *worker) {
    if (state == NULL || worker == NULL || worker->config == NULL || worker->udp_pending_budget == NULL ||
        worker->udp_session_cap == 0U || worker->udp_binding_cap == 0U ||
        worker->udp_pending_budget->cap_bytes < bpf2socks_udp_downlink_slot_size(false)) {
        errno = EINVAL;
        return -1;
    }
    memset(state, 0, sizeof(*state));
    state->epoll_fd = -1;
    state->dns_raw4_fd = -1;
    state->dns_raw6_fd = -1;
    state->token_notice4_fd = -1;
    state->token_notice6_fd = -1;
    state->next_deadline_ms = BPF2SOCKS_NO_DEADLINE;
    state->fastpath = &worker->config->fastpath;
    state->relay_registry = worker->udp_relay_registry;
    state->destroy_events_fd = -1;
    state->release_retry_due_ms = BPF2SOCKS_NO_DEADLINE;
    state->batch_size = worker->config->udp_batch_size < BPF2SOCKS_UDP_MAX_BATCH
        ? worker->config->udp_batch_size
        : BPF2SOCKS_UDP_MAX_BATCH;
    state->idle_timeout_ms = (uint64_t)worker->config->udp_idle_timeout_milliseconds;
    for (uint32_t i = 0U; i < BPF2SOCKS_DNS_CHANNELS_PER_WORKER; ++i) {
        state->dns_channels[i].index = i;
        state->dns_channels[i].tcp_fd = -1;
        state->dns_channels[i].udp_fd = -1;
        state->dns_channels[i].control_ref.kind = BPF2SOCKS_UDP_FD_DNS_CONTROL;
        state->dns_channels[i].control_ref.fd = -1;
        state->dns_channels[i].control_ref.dns_channel_index = i;
        state->dns_channels[i].relay_ref.kind = BPF2SOCKS_UDP_FD_DNS_RELAY;
        state->dns_channels[i].relay_ref.fd = -1;
        state->dns_channels[i].relay_ref.dns_channel_index = i;
    }
    state->released_ports = calloc(1U, BPF2SOCKS_UDP_PORT_BITMAP_BYTES);
    state->port_destroyed_ms = calloc(65536U, sizeof(*state->port_destroyed_ms));
    size_t max_sessions = worker->udp_session_cap;
    state->binding_cap = worker->udp_binding_cap;
    state->pending_budget = worker->udp_pending_budget;
    state->sessions = calloc(max_sessions, sizeof(*state->sessions));
    state->bindings = calloc(state->binding_cap, sizeof(*state->bindings));
    state->session_refs = calloc(max_sessions, sizeof(*state->session_refs));
    state->event_cap = max_sessions * 3U + state->binding_cap + 2U +
        BPF2SOCKS_DNS_CHANNELS_PER_WORKER * 2U;
    state->events = calloc(state->event_cap, sizeof(*state->events));
    state->event_generations = calloc(state->event_cap, sizeof(*state->event_generations));
    state->session_buckets = calloc(BPF2SOCKS_SESSION_HASH_BUCKETS, sizeof(*state->session_buckets));
    if (state->released_ports == NULL || state->port_destroyed_ms == NULL ||
        state->sessions == NULL || state->bindings == NULL || state->session_refs == NULL ||
        state->events == NULL || state->event_generations == NULL || state->session_buckets == NULL) {
        errno = ENOMEM;
        goto fail;
    }
    if (bpf2socks_udp_binding_index_init(&state->binding_index, state->binding_cap) < 0) goto fail;
    if (worker->config->policy.enable_dns_hijack &&
        bpf2socks_dns_table_init(&state->dns_table, BPF2SOCKS_DNS_CHANNELS_PER_WORKER,
            BPF2SOCKS_DNS_MAX_TRANSACTIONS_PER_WORKER) < 0) goto fail;
    state->session_cap = max_sessions;
    state->listener4_ref.kind = BPF2SOCKS_UDP_FD_LISTENER4;
    state->listener4_ref.fd = -1;
    state->listener6_ref.kind = BPF2SOCKS_UDP_FD_LISTENER6;
    state->listener6_ref.fd = -1;
    return 0;

fail: {
    int saved = errno;
    free_state(state);
    errno = saved;
    return -1;
}
}

static void free_state(struct bpf2socks_udp_state *state) {
    if (state == NULL) return;
    bpf2socks_uring_close(state);
    for (uint32_t i = 0U; i < BPF2SOCKS_DNS_CHANNELS_PER_WORKER; ++i) {
        bpf2socks_udp_dns_close_channel(state, &state->dns_channels[i], bpf2socks_now_ms());
    }
    if (state->dns_raw4_fd >= 0) {
        close(state->dns_raw4_fd);
        state->dns_raw4_fd = -1;
    }
    if (state->dns_raw6_fd >= 0) {
        close(state->dns_raw6_fd);
        state->dns_raw6_fd = -1;
    }
    if (state->token_notice4_fd >= 0) {
        close(state->token_notice4_fd);
        state->token_notice4_fd = -1;
    }
    if (state->token_notice6_fd >= 0) {
        close(state->token_notice6_fd);
        state->token_notice6_fd = -1;
    }
    if (state->destroy_events_fd >= 0) {
        close(state->destroy_events_fd);
        state->destroy_events_fd = -1;
    }
    if (state->epoll_fd >= 0) {
        close(state->epoll_fd);
        state->epoll_fd = -1;
    }
    for (size_t i = 0; i < state->sessions_initialized; ++i) {
        bpf2socks_udp_session_close(state, &state->sessions[i]);
    }
    bpf2socks_udp_downlink_free_retired(state);
    free(state->session_buckets);
    free(state->events);
    free(state->event_generations);
    free(state->session_refs);
    bpf2socks_udp_binding_index_free(&state->binding_index);
    free(state->bindings);
    free(state->sessions);
    bpf2socks_dns_table_free(&state->dns_table);
    free(state->token_cache);
    free(state->released_ports);
    free(state->port_destroyed_ms);
    memset(state, 0, sizeof(*state));
}

/*
 * Mirrors the expiry walks: each list is ordered oldest first, and an expired
 * entry with queued replies is covered by the channel's stall deadline.
 */
static uint64_t udp_next_deadline(
    const struct bpf2socks_udp_state *state,
    const struct bpf2socks_runtime_config *config,
    uint64_t now_ms) {
    uint64_t next = BPF2SOCKS_NO_DEADLINE;
    uint64_t idle_ms = state->idle_timeout_ms;
    for (const struct bpf2socks_udp_client_session *session = state->lru_head;
         session != NULL && session->used;
         session = session->lru_next) {
        uint64_t deadline = session->last_seen_ms + idle_ms;
        if (deadline > now_ms || session->downlink_pending_count == 0U) {
            bpf2socks_deadline_note(&next, deadline);
            break;
        }
    }
    bpf2socks_deadline_note(&next, state->release_retry_due_ms);
    if (state->downlink_oldest) bpf2socks_deadline_note(&next, state->downlink_oldest->expires_ms);
    if (state->downlink_retries) bpf2socks_deadline_note(&next, state->downlink_retries->retry_ms);
    for (const struct bpf2socks_udp_reply_binding *binding = state->binding_lru_head;
         binding != NULL && binding->used;
         binding = binding->lru_next) {
        uint64_t deadline = binding->last_seen_ms + idle_ms;
        if (deadline > now_ms || binding->downlink_pending_count == 0U) {
            bpf2socks_deadline_note(&next, deadline);
            break;
        }
    }
    if (state->handshake_head != NULL) {
        bpf2socks_deadline_note(&next,
            state->handshake_head->handshake_started_ms + config->connect_timeout_milliseconds);
    }
    if (!state->dns_table.transactions) return next;
    uint64_t dns_sent_at_ms = 0U;
    if (bpf2socks_dns_table_oldest(&state->dns_table, &dns_sent_at_ms)) {
        bpf2socks_deadline_note(&next, dns_sent_at_ms + config->dns_transaction_timeout_milliseconds);
    }
    for (uint32_t i = 0U; i < BPF2SOCKS_DNS_CHANNELS_PER_WORKER; ++i) {
        const struct bpf2socks_udp_dns_channel *channel = &state->dns_channels[i];
        if (channel->stage == BPF2SOCKS_UDP_DNS_IDLE || channel->stage == BPF2SOCKS_UDP_DNS_READY ||
            channel->stage_started_ms == 0U) {
            continue;
        }
        bpf2socks_deadline_note(&next,
            channel->stage_started_ms + BPF2SOCKS_DNS_HANDSHAKE_TIMEOUT_MILLISECONDS);
    }
    return next;
}

static void udp_run_maintenance(
    struct bpf2socks_udp_state *state,
    struct bpf2socks_bridge_worker *worker,
    uint64_t *next_stats_publish_ms) {
    uint64_t now_ms = bpf2socks_now_ms();
    if (now_ms >= state->next_deadline_ms) {
        bpf2socks_udp_downlink_maintain(state, worker, now_ms);
        bpf2socks_udp_binding_expire_idle(state, worker, now_ms);
        bpf2socks_udp_session_expire_handshakes(state, worker, now_ms);
        bpf2socks_udp_session_expire_idle(state, now_ms);
        bpf2socks_udp_release_retry(state, worker, now_ms);
        if (state->dns_table.transactions) {
            bpf2socks_udp_dns_expire_transactions(state, worker, now_ms);
            bpf2socks_udp_dns_expire_handshakes(state, now_ms);
        }
    }
    if (state->plain_waiters || state->gro_waiters) bpf2socks_udp_downlink_resume_budget_waiters(state);
    bpf2socks_udp_downlink_free_retired(state);
    bpf2socks_bridge_publish_stats(worker, true, now_ms, next_stats_publish_ms);
    bpf2socks_udp_release_disarm_if_idle(state);
    state->next_deadline_ms = udp_next_deadline(state, worker->config, now_ms);
}

int bpf2socks_bridge_udp_run(struct bpf2socks_bridge_worker *worker) {
    if (worker == NULL || worker->udp4_listener_fd < 0 || worker->config == NULL) return -1;
    struct bpf2socks_udp_state state;
    if (init_state(&state, worker) < 0) return -1;

    state.epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (state.epoll_fd < 0) {
        free_state(&state);
        return -1;
    }
    struct epoll_event stop_event;
    memset(&stop_event, 0, sizeof(stop_event));
    stop_event.events = EPOLLIN;
    int stop_fd = bpf2socks_stop_event_fd();
    if (stop_fd < 0 || epoll_ctl(state.epoll_fd, EPOLL_CTL_ADD, stop_fd, &stop_event) != 0) {
        int saved = stop_fd < 0 ? EINVAL : errno;
        free_state(&state);
        errno = saved;
        return -1;
    }
    state.worker_id = worker->id;
    state.budget_wake_ref.kind = BPF2SOCKS_UDP_FD_BUDGET_WAKE;
    state.budget_wake_ref.fd = state.pending_budget->wake_fds[worker->id];
    if (bpf2socks_udp_epoll_add(&state, state.budget_wake_ref.fd, &state.budget_wake_ref) < 0) {
        free_state(&state);
        return -1;
    }
    state.destroy_events_fd = bpf2socks_udp_destroy_events_open();
    state.destroy_events_ref.kind = BPF2SOCKS_UDP_FD_DESTROY_EVENTS;
    state.destroy_events_ref.fd = state.destroy_events_fd;
    if (state.destroy_events_fd < 0) {
        int saved = errno;
        bpf2socks_log("UDP socket destroy notifications are unavailable: errno=%d", saved);
        free_state(&state);
        errno = saved;
        return -1;
    }
    state.listener4_ref.fd = worker->udp4_listener_fd;
    if (bpf2socks_udp_epoll_add(&state, worker->udp4_listener_fd, &state.listener4_ref) < 0) {
        free_state(&state);
        return -1;
    }
    if (worker->udp6_listener_fd >= 0) {
        state.listener6_ref.fd = worker->udp6_listener_fd;
        if (bpf2socks_udp_epoll_add(&state, worker->udp6_listener_fd, &state.listener6_ref) < 0) {
            free_state(&state);
            return -1;
        }
    }

    /* Handlers run serially. Pending packets own copies, so both directions
     * can share the payload storage and reuse their receive vectors. */
    const uint32_t batch = state.batch_size;
    const size_t stride = BPF2SOCKS_UDP_BUFFER_SIZE + BPF2SOCKS_MAX_SOCKS5_UDP_HEADER;
    uint8_t *payloads = malloc(batch * stride);
    if (payloads == NULL) {
        free_state(&state);
        errno = ENOMEM;
        return -1;
    }
    struct mmsghdr client[batch], upstream[batch];
    /* GRO shares payloads with regular receives but needs its own control data. */
    const uint32_t gro_count = state.fastpath->gro4 || state.fastpath->gro6 ? batch : 1;
    struct mmsghdr gro[gro_count];
    _Alignas(struct cmsghdr) char gro_control[gro_count][CMSG_SPACE(sizeof(int))];
    state.gro_slots = gro;
    struct iovec client_iov[batch], upstream_iov[batch];
    struct sockaddr_storage addrs[batch];
    /* Each listener supplies one pktinfo message. IPv6 needs the larger buffer. */
    _Alignas(struct cmsghdr) char control[batch][CMSG_SPACE(sizeof(struct in6_pktinfo))];
    for (uint32_t i = 0; i < batch; ++i) {
        uint8_t *slot = payloads + i * stride;
        client_iov[i] = (struct iovec){slot, BPF2SOCKS_UDP_BUFFER_SIZE};
        upstream_iov[i] = (struct iovec){slot, stride};
        client[i].msg_hdr = (struct msghdr){
            .msg_iov = &client_iov[i], .msg_iovlen = 1,
            .msg_name = &addrs[i], .msg_namelen = sizeof(addrs[i]),
            .msg_control = control[i], .msg_controllen = sizeof(control[i]),
        };
        upstream[i].msg_hdr = (struct msghdr){.msg_iov = &upstream_iov[i], .msg_iovlen = 1};
    }

    for (uint32_t i = 0; i < gro_count; ++i) {
        gro[i].msg_hdr = (struct msghdr){
            .msg_iov = &upstream_iov[i], .msg_iovlen = 1,
            .msg_control = gro_control[i], .msg_controllen = sizeof(gro_control[i]),
        };
    }
    if (state.fastpath->uring) bpf2socks_uring_open(&state, worker->config->worker_count);
    int result = 0;
    int wait_errno = 0;
    uint64_t next_stats_publish_ms = 0U;
    while (!bpf2socks_stop_requested()) {
        if (state.release_error) {
            wait_errno = state.release_error;
            result = -1;
            break;
        }
        int timeout = bpf2socks_deadline_wait_timeout(
            state.next_deadline_ms,
            state.next_deadline_ms == BPF2SOCKS_NO_DEADLINE ? 0U : bpf2socks_now_ms(),
            worker->stats_snapshot_mutex_initialized);
        int ready = state.uring ? bpf2socks_uring_wait(&state, timeout)
            : epoll_wait(state.epoll_fd, state.events, (int)state.event_cap, timeout);
        if (ready < 0 && errno == EINTR) {
            continue;
        }
        if (ready < 0) {
            wait_errno = errno;
            result = -1;
            break;
        }
        if (bpf2socks_stop_requested()) break;
        /* Earlier events may recycle a session or DNS channel referenced later. */
        bool destroyed = false;
        for (int i = 0; i < ready; ++i) {
            struct bpf2socks_udp_fd_ref *ref = state.events[i].data.ptr;
            state.event_generations[i] = ref == NULL ? 0U : ref->generation;
            if (ref == &state.destroy_events_ref) {
                if (state.events[i].events & EPOLLHUP) state.release_error = EIO;
                destroyed = true;
            }
        }
        /* Retire closed owners before delivering replies ready in the same batch. */
        if (destroyed) bpf2socks_udp_release_handle_events(&state, worker, bpf2socks_now_ms());
        for (int i = 0; i < ready; ++i) {
            struct bpf2socks_udp_fd_ref *ref = state.events[i].data.ptr;
            if (ref == NULL || ref->generation != state.event_generations[i]) continue;
            uint32_t events = state.events[i].events;
            if (ref->kind == BPF2SOCKS_UDP_FD_BUDGET_WAKE) {
                uint64_t wakeups;
                if ((events & EPOLLHUP) || (read(ref->fd, &wakeups, sizeof(wakeups)) < 0 &&
                        errno != EAGAIN && errno != EINTR)) {
                    wait_errno = (events & EPOLLHUP) ? EIO : errno;
                    result = -1;
                    break;
                }
                continue;
            }
            if (ref->kind == BPF2SOCKS_UDP_FD_LISTENER4 || ref->kind == BPF2SOCKS_UDP_FD_LISTENER6) {
                /* Consume asynchronous datagram errors even without a readable packet. */
                if (events & EPOLLERR) {
                    int error;
                    socklen_t size = sizeof(error);
                    if (getsockopt(ref->fd, SOL_SOCKET, SO_ERROR, &error, &size) != 0) {
                        wait_errno = errno;
                        result = -1;
                        break;
                    }
                    ++worker->udp_stats.udp_send_errors;
                }
                if (events & EPOLLHUP) {
                    wait_errno = EIO;
                    result = -1;
                    break;
                }
                if (events & EPOLLIN) bpf2socks_udp_handle_client_packets(&state, worker, ref->fd, client, sizeof(control[0]));
            } else if (ref->kind == BPF2SOCKS_UDP_FD_SESSION_CONTROL &&
                ref->session != NULL &&
                ref->session->used) {
                if (ref->session->stage != BPF2SOCKS_UDP_SESSION_READY) {
                    if (bpf2socks_udp_associate_advance(&state, worker, ref->session, events) < 0) {
                        ++worker->udp_stats.udp_send_errors;
                        bpf2socks_udp_session_drop(&state, ref->session);
                    }
                } else {
                    bpf2socks_udp_session_control_event(&state, ref->session, events);
                }
            } else if (ref->kind == BPF2SOCKS_UDP_FD_SESSION_RELAY &&
                ref->session != NULL &&
                ref->session->used &&
                ref->session->stage == BPF2SOCKS_UDP_SESSION_READY) {
                if ((events & (EPOLLERR | EPOLLHUP)) != 0) {
                    bpf2socks_udp_session_drop(&state, ref->session);
                } else if ((events & EPOLLIN) != 0) {
                    bpf2socks_udp_handle_upstream_packets(&state, worker, ref->session, upstream);
                }
            } else if (ref->kind == BPF2SOCKS_UDP_FD_DOWNLINK &&
                ref->downlink != NULL &&
                ref->session != NULL &&
                ref->session->used) {
                if ((events & (EPOLLERR | EPOLLHUP)) != 0) {
                    ++worker->udp_stats.udp_send_errors;
                    bpf2socks_udp_session_drop(&state, ref->session);
                } else if ((events & EPOLLOUT) != 0 &&
                    bpf2socks_udp_downlink_flush_channel(&state, worker, ref->downlink) < 0) {
                    ++worker->udp_stats.udp_send_errors;
                    BPF2SOCKS_LOG_THROTTLED("failed to retry UDP response to client: errno=%d", errno);
                    bpf2socks_udp_session_drop(&state, ref->session);
                }
            } else if (ref->kind == BPF2SOCKS_UDP_FD_DNS_CONTROL &&
                ref->dns_channel_index < BPF2SOCKS_DNS_CHANNELS_PER_WORKER) {
               struct bpf2socks_udp_dns_channel *channel = &state.dns_channels[ref->dns_channel_index];
                bpf2socks_udp_dns_control_event(&state, worker, channel, events, bpf2socks_now_ms());
            } else if (ref->kind == BPF2SOCKS_UDP_FD_DNS_RELAY &&
                ref->dns_channel_index < BPF2SOCKS_DNS_CHANNELS_PER_WORKER) {
                struct bpf2socks_udp_dns_channel *channel = &state.dns_channels[ref->dns_channel_index];
                if (!channel->available || channel->udp_fd < 0) {
                    continue;
                }
                if ((events & (EPOLLERR | EPOLLHUP)) != 0) {
                    bpf2socks_udp_dns_close_channel(&state, channel, bpf2socks_now_ms());
                } else if ((events & EPOLLIN) != 0) {
                    bpf2socks_udp_dns_handle_upstream(&state, worker, channel, upstream);
                }
            }
        }
        if (result != 0) break;
        if (state.uring && bpf2socks_uring_dispatch(&state, worker) < 0) {
            wait_errno = errno;
            result = -1;
            break;
        }
        udp_run_maintenance(&state, worker, &next_stats_publish_ms);
    }

    bpf2socks_bridge_publish_stats(worker, true, 0U, NULL);
    free(payloads);
    free_state(&state);
    if (result != 0) errno = wait_errno;
    return result;
}
