/**
 * @file ml_tcp.c
 * @brief MicroLink v2 TCP Socket API
 *
 * Provides TCP connections over the Tailscale VPN tunnel.
 * Uses standard BSD sockets routed through the WireGuard netif.
 *
 * Source binding alone does not constrain egress when WG is down.
 * Pin every TCP PCB to the current WG interface as well as its VPN IP.
 * Missing/down interfaces or binding failures must not use a default route.
 */

#include "microlink_internal.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "lwip/sockets.h"
#include "lwip/netdb.h"
#include "lwip/netif.h"
#include "wireguardif_owner.h"
#include "wireguardif_rx_stats.h"
#include <string.h>
#include <fcntl.h>

static const char *TAG = "ml_tcp";

/* ============================================================================
 * Internal Types
 * ========================================================================== */

struct microlink_tcp_socket {
    microlink_t *ml;
    int fd;
    uint32_t peer_ip;
    uint16_t peer_port;
    bool connected;
};

/* Snapshot only under the TCPIP owner; BSD socket calls dispatch separately. */
typedef struct {
    microlink_t *ml;
    struct netif *netif;
    uint32_t vpn_ip;
    uint8_t index;
    uint8_t flags; /* normalized: up=1, link=2, VPN identity match=4 */
    struct ifreq iface;
    int error;
} ml_tcp_vpn_bind_ctx;

static void ml_tcp_vpn_snapshot(void *arg) {
    ml_tcp_vpn_bind_ctx *c = arg;
    struct netif *n;
    LWIP_ASSERT_CORE_LOCKED();
    c->error = ENODEV;
    if (!c->ml->wg_netif || c->ml->vpn_ip == 0) return;
    /* Check membership before dereferencing a potentially removed netif. */
    NETIF_FOREACH(n) {
        if (n == (struct netif *)c->ml->wg_netif) break;
    }
    if (!n) return;
    c->index = netif_get_index(n);
    c->flags = (netif_is_up(n) ? 1 : 0) | (netif_is_link_up(n) ? 2 : 0);
    if (!IP_IS_V4(&n->ip_addr) ||
        ip4_addr_get_u32(netif_ip4_addr(n)) != htonl(c->ml->vpn_ip)) {
        c->error = EADDRNOTAVAIL;
        return;
    }
    c->flags |= 4;
    if (!netif_is_up(n) || !netif_is_link_up(n)) {
        c->error = ENETDOWN;
        return;
    }
    if (c->index == NETIF_NO_INDEX ||
        !netif_index_to_name(c->index, c->iface.ifr_name) ||
        c->iface.ifr_name[0] == 0 || netif_find(c->iface.ifr_name) != n) return;
    c->netif = n;
    c->vpn_ip = c->ml->vpn_ip;
    c->error = 0;
}

static void ml_tcp_close_error(int fd, int error) {
    close(fd);
    errno = error;
}

/* SDK 6.1 SO_BINDTODEVICE expects struct ifreq, not a string. It calls
 * tcp_bind_netif: tcp_route uses the pinned index without a STA fallback.
 * Initial and retry sockets must both pass this fail-closed setup. */
static bool ml_tcp_bind_vpn(int fd, microlink_t *ml, uint32_t dest_ip,
                            uint16_t dest_port, uint8_t *netif_index) {
    ml_tcp_vpn_bind_ctx c = { .ml = ml };
    ml_tcp_vpn_bind_ctx check = { .ml = ml };
    int error;
    if (wireguardif_owner_current()) {
        /* BSD sockets cannot run under the non-recursive core lock. */
        error = EDEADLK;
        goto fail;
    }
    if (wireguardif_owner_call(ml_tcp_vpn_snapshot, &c) != ERR_OK) {
        error = EIO;
        goto fail;
    }
    *netif_index = c.index;
    if (c.error) { error = c.error; goto fail; }
    if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, &c.iface, sizeof(c.iface)) != 0) {
        error = errno;
        goto fail;
    }
    struct sockaddr_in src = {
        .sin_family = AF_INET,
        .sin_port = 0,
        .sin_addr.s_addr = htonl(c.vpn_ip),
    };
    if (bind(fd, (struct sockaddr *)&src, sizeof(src)) != 0) {
        error = errno;
        goto fail;
    }
    /* Reject teardown/address changes during the socket operations. */
    if (wireguardif_owner_call(ml_tcp_vpn_snapshot, &check) != ERR_OK) {
        error = EIO;
        goto fail;
    }
    if (check.error) { c = check; error = check.error; goto fail; }
    if (check.netif != c.netif || check.index != c.index ||
        check.vpn_ip != c.vpn_ip || strcmp(check.iface.ifr_name, c.iface.ifr_name)) {
        error = ENODEV;
        goto fail;
    }
    wireguardif_tx_note(8, 0, c.index, c.flags, 0, dest_port, dest_ip, 0);
    return true;
fail:
    ESP_LOGE(TAG, "VPN socket pin/bind failed: errno=%d", error);
    ml_tcp_close_error(fd, error);
    wireguardif_tx_note(8, 0, c.index, c.flags, 0, dest_port, dest_ip, -error);
    errno = error;
    return false;
}

/* Last completed request only; getter never touches sockets, WG, or credentials. */
static portMUX_TYPE ml_tcp_diag_mux = portMUX_INITIALIZER_UNLOCKED;
static microlink_tcp_connect_diag_t ml_tcp_last_connect;
static uint32_t ml_tcp_request_id;

void microlink_tcp_get_last_connect(microlink_tcp_connect_diag_t *out) {
    if (!out) return;
    portENTER_CRITICAL(&ml_tcp_diag_mux);
    *out = ml_tcp_last_connect;
    portEXIT_CRITICAL(&ml_tcp_diag_mux);
}

static uint32_t ml_tcp_next_request(void) {
    portENTER_CRITICAL(&ml_tcp_diag_mux);
    uint32_t id = ++ml_tcp_request_id;
    portEXIT_CRITICAL(&ml_tcp_diag_mux);
    return id;
}

static int64_t ml_tcp_remaining_us(int64_t deadline) {
    int64_t left = deadline - esp_timer_get_time();
    return left > 0 ? left : 0;
}

/* Floor to whole ticks: never add a fixed 500/3000ms beyond the budget.
 * A sub-tick remainder is deliberately treated as exhausted, not an infinite wait. */
static bool ml_tcp_delay(int64_t deadline, uint32_t cap_ms) {
    int64_t left = ml_tcp_remaining_us(deadline);
    int64_t cap = (int64_t)cap_ms * 1000;
    TickType_t ticks = (TickType_t)((left < cap ? left : cap) /
                                   ((int64_t)portTICK_PERIOD_MS * 1000));
    if (!ticks) return false;
    vTaskDelay(ticks);
    return ml_tcp_remaining_us(deadline) > 0;
}

static void ml_tcp_publish(microlink_tcp_connect_diag_t *d,
                           int64_t start, int error) {
    d->error = error;
    /* Publishing must not add owner dispatch/core-lock waits after deadline. */
    d->elapsed_ms = (uint32_t)((esp_timer_get_time() - start) / 1000);
    portENTER_CRITICAL(&ml_tcp_diag_mux);
    ml_tcp_last_connect = *d;
    portEXIT_CRITICAL(&ml_tcp_diag_mux);
    errno = error;
}

/* SO_SNDTIMEO does not bound lwIP blocking connect. Nonblocking connect and
 * select use the same monotonic deadline, then SO_ERROR verifies completion. */
static int ml_tcp_connect_until(int fd, const struct sockaddr_in *dest, int64_t deadline) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return -1;
    if (!ml_tcp_remaining_us(deadline)) { errno = ETIMEDOUT; return -1; }
    int rc = connect(fd, (const struct sockaddr *)dest, sizeof(*dest));
    if (rc != 0 && errno != EINPROGRESS && errno != EWOULDBLOCK && errno != EALREADY) return -1;
    while (rc != 0) {
        int64_t left = ml_tcp_remaining_us(deadline);
        if (!left) { errno = ETIMEDOUT; return -1; }
        struct timeval tv = { .tv_sec = left / 1000000, .tv_usec = left % 1000000 };
        fd_set writefds, errorfds;
        FD_ZERO(&writefds); FD_ZERO(&errorfds);
        FD_SET(fd, &writefds); FD_SET(fd, &errorfds);
        rc = select(fd + 1, NULL, &writefds, &errorfds, &tv);
        if (rc < 0) { if (errno == EINTR) { rc = -1; continue; } return -1; }
        if (rc == 0) { errno = ETIMEDOUT; return -1; }
        int error = 0;
        socklen_t size = sizeof(error);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) != 0) return -1;
        if (error) { errno = error; return -1; }
        rc = 0;
    }
    if (!ml_tcp_remaining_us(deadline)) { errno = ETIMEDOUT; return -1; }
    return fcntl(fd, F_SETFL, flags);
}

microlink_tcp_socket_t *microlink_tcp_connect(microlink_t *ml, uint32_t dest_ip,
                                                uint16_t dest_port,
                                                uint32_t timeout_ms) {
    int64_t start = esp_timer_get_time();
    /* uint32 ms fits int64 us, including UINT32_MAX; zero has a finite default. */
    int64_t deadline = start + (int64_t)(timeout_ms ? timeout_ms : 15000) * 1000;
    microlink_tcp_connect_diag_t d = { .request_id = ml_tcp_next_request(),
        .peer_ip = dest_ip, .peer_port = dest_port, .wg_index = -1,
        .stage = ML_TCP_CONNECT_INPUT };
    int error = EINVAL;
    int fd = -1;
    microlink_tcp_socket_t *sock = NULL;
    if (!ml || !dest_ip || !dest_port) goto done;
    if (wireguardif_owner_current()) { error = EDEADLK; goto done; }
    if (ml->state != ML_STATE_CONNECTED) { error = ENOTCONN; goto done; }

    d.stage = ML_TCP_CONNECT_WG_WAIT;
    bool tunnel_up = ml_wg_mgr_peer_is_up(ml, dest_ip);
    d.wg_ready_before = tunnel_up;
    if (!tunnel_up && ml_tcp_remaining_us(deadline)) {
        ml_wg_mgr_trigger_handshake(ml, dest_ip);
        if (ml_tcp_remaining_us(deadline)) ml_wg_mgr_send_cmm(ml, dest_ip);
    }
    int64_t next_handshake = start + 5000000;
    while (!tunnel_up && ml_tcp_remaining_us(deadline)) {
        if (!ml_tcp_delay(deadline, 500)) break;
        tunnel_up = ml_wg_mgr_peer_is_up(ml, dest_ip);
        if (!tunnel_up && esp_timer_get_time() >= next_handshake && ml_tcp_remaining_us(deadline)) {
            ml_wg_mgr_trigger_handshake(ml, dest_ip);
            if (ml_tcp_remaining_us(deadline)) ml_wg_mgr_send_cmm(ml, dest_ip);
            next_handshake = esp_timer_get_time() + 5000000;
        }
    }
    d.wg_wait_ms = (uint32_t)((esp_timer_get_time() - start) / 1000);
    d.wg_ready_after = tunnel_up;
    if (!tunnel_up || !ml_tcp_remaining_us(deadline)) { error = ETIMEDOUT; goto done; }

    struct sockaddr_in dest = { .sin_family = AF_INET, .sin_port = htons(dest_port),
                               .sin_addr.s_addr = htonl(dest_ip) };
    /* Reserve half of the remaining TCP budget for a real retry, including
     * its fresh fail-closed pin/bind. Tiny budgets get one attempt, not a
     * zero-timeout select (which can mean an unbounded wait in other APIs). */
    int64_t tcp_budget = ml_tcp_remaining_us(deadline);
    bool retry_allowed = tcp_budget >= (int64_t)portTICK_PERIOD_MS * 2000;
    int64_t first_deadline = retry_allowed ? deadline - tcp_budget / 2 : deadline;
    for (int attempt = 0; attempt < 2; ++attempt) {
        if (!ml_tcp_remaining_us(deadline)) { error = ETIMEDOUT; goto done; }
        d.stage = ML_TCP_CONNECT_SOCKET;
        fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (fd < 0) { error = errno; goto done; }
        d.stage = ML_TCP_CONNECT_BIND;
        if (!ml_tcp_bind_vpn(fd, ml, dest_ip, dest_port, &d.netif_index)) {
            error = errno; fd = -1; goto done; /* helper already closed */
        }
        d.stage = attempt ? ML_TCP_CONNECT_RETRY : ML_TCP_CONNECT_FIRST;
        if (ml_tcp_connect_until(fd, &dest, attempt ? deadline : first_deadline) == 0) break;
        error = errno;
        if (attempt) d.retry_error = error; else d.first_error = error;
        ml_tcp_close_error(fd, error); fd = -1;
        if (attempt || !retry_allowed || (error != EHOSTUNREACH && error != ENETUNREACH && error != ETIMEDOUT)) goto done;
        if (!ml_tcp_remaining_us(deadline)) { error = ETIMEDOUT; goto done; }
        d.stage = ML_TCP_CONNECT_RETRY_WAIT;
        /* An established peer needs neither a rekey nor a fixed backoff that
         * would consume the reserved retry window. Prepare only a down peer. */
        if (!ml_wg_mgr_peer_is_up(ml, dest_ip)) {
            ml_wg_mgr_trigger_handshake(ml, dest_ip);
            if (ml_tcp_remaining_us(deadline)) ml_wg_mgr_send_cmm(ml, dest_ip);
            if (!ml_tcp_delay(deadline, 3000)) { error = ETIMEDOUT; goto done; }
        }
    }
    if (!ml_tcp_remaining_us(deadline)) { error = ETIMEDOUT; goto done; }
    /* Restore ordinary blocking send/recv semantics only after bounded connect. */
    int64_t left = ml_tcp_remaining_us(deadline);
    if (!left) { error = ETIMEDOUT; goto done; }
    struct timeval tv = { .tv_sec = left / 1000000, .tv_usec = left % 1000000 };
    struct timeval rtv = { .tv_sec = 10 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
    int one = 1, idle = 30, interval = 10, count = 3;
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &interval, sizeof(interval));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &count, sizeof(count));
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    d.stage = ML_TCP_CONNECT_ALLOCATION;
    sock = calloc(1, sizeof(*sock));
    if (!sock) { error = ENOMEM; goto done; }
    if (!ml_tcp_remaining_us(deadline)) {
        free(sock); sock = NULL; error = ETIMEDOUT; goto done;
    }
    sock->ml = ml; sock->fd = fd; sock->peer_ip = dest_ip;
    sock->peer_port = dest_port; sock->connected = true;
    fd = -1; error = 0; d.stage = ML_TCP_CONNECT_SUCCESS;
done:
    if (fd >= 0) ml_tcp_close_error(fd, error);
    if (error) ESP_LOGE(TAG, "TCP connect failed: stage=%u errno=%d first=%ld retry=%ld",
                       d.stage, error, (long)d.first_error, (long)d.retry_error);
    ml_tcp_publish(&d, start, error);
    return sock;
}

esp_err_t microlink_tcp_send(microlink_tcp_socket_t *sock, const void *data, size_t len) {
    if (!sock || !sock->connected || sock->fd < 0) return ESP_ERR_INVALID_STATE;
    if (!data || len == 0) return ESP_ERR_INVALID_ARG;

    size_t sent = 0;
    while (sent < len) {
        int n = send(sock->fd, (const uint8_t *)data + sent, len - sent, 0);
        if (n <= 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                vTaskDelay(pdMS_TO_TICKS(10));
                continue;
            }
            ESP_LOGE(TAG, "TCP send failed: n=%d errno=%d (sent %d/%d)",
                     n, errno, (int)sent, (int)len);
            sock->connected = false;
            return ESP_FAIL;
        }
        sent += n;
    }

    return ESP_OK;
}

int microlink_tcp_recv(microlink_tcp_socket_t *sock, void *buffer, size_t len,
                        uint32_t timeout_ms) {
    if (!sock || !sock->connected || sock->fd < 0) return -1;
    if (!buffer || len == 0) return -1;

    if (timeout_ms > 0) {
        struct timeval tv = {
            .tv_sec = timeout_ms / 1000,
            .tv_usec = (timeout_ms % 1000) * 1000,
        };
        setsockopt(sock->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }

    int n = recv(sock->fd, buffer, len, 0);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;  /* Timeout, no data */
        }
        ESP_LOGE(TAG, "TCP recv failed: errno=%d", errno);
        sock->connected = false;
        return -1;
    }
    if (n == 0) {
        /* Peer closed connection */
        ESP_LOGI(TAG, "TCP peer closed connection");
        sock->connected = false;
        return -1;
    }

    return n;
}

bool microlink_tcp_is_connected(const microlink_tcp_socket_t *sock) {
    return sock && sock->connected && sock->fd >= 0;
}

void microlink_tcp_close(microlink_tcp_socket_t *sock) {
    if (!sock) return;

    if (sock->fd >= 0) {
        /* Graceful shutdown */
        shutdown(sock->fd, SHUT_RDWR);
        close(sock->fd);
        sock->fd = -1;
    }

    char ip_str[16];
    microlink_ip_to_str(sock->peer_ip, ip_str);
    ESP_LOGI(TAG, "TCP socket to %s:%u closed", ip_str, sock->peer_port);

    sock->connected = false;
    free(sock);
}
