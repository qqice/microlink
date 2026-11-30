/**
 * @file ml_derp.c
 * @brief Unified DERP I/O Task + Connection Management
 *
 * Single task handles BOTH reading and writing to DERP TLS connection.
 * This eliminates the need for a TLS mutex since only one task touches
 * the SSL context. Matches v1's single-threaded DERP model.
 *
 * Architecture:
 * - Poll for incoming DERP frames (TLS read) every iteration
 * - Drain TX queue between reads (TLS write)
 * - No mutex needed — single task owns the SSL context exclusively
 *
 * Backpressure strategy (from tailscaled):
 * When queue is full, dequeue oldest packet and retry up to 3 times.
 * If still full, drop the new packet.
 *
 * Reference: tailscale/wgengine/magicsock/derp.go (runDerpWriter)
 *            tailscale/derp/derphttp/derphttp_client.go
 */

#include "microlink_internal.h"
#include "wireguardif_rx_stats.h"
#include "esp_log.h"
#include "esp_crt_bundle.h"
#include "esp_timer.h"
#include "esp_random.h"
#include "lwip/sockets.h"
#include "lwip/netdb.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/error.h"
#include "nacl_box.h"
#include <string.h>
#include <psa/crypto.h>
#include <errno.h>
#include <fcntl.h>

static const char *TAG = "ml_derp";

/* Candidate recorder: fixed RAM, single DERP producer, no observer gates. */
static portMUX_TYPE derp_candidate_mux = portMUX_INITIALIZER_UNLOCKED;
typedef struct {
    microlink_derp_candidate_t ring[MICROLINK_DERP_CANDIDATE_CAPACITY];
    microlink_derp_candidate_t failure;
} derp_candidate_store_t;
static derp_candidate_store_t *derp_candidate_store;
static bool derp_candidate_allocation_attempted;
static uint32_t derp_candidate_allocation_failures;
static uint32_t derp_candidate_head, derp_candidate_count, derp_candidate_seq;
static uint32_t derp_candidate_dropped, derp_candidate_attempts;
static bool derp_candidate_has_failure;
bool microlink_derp_candidate_peek(microlink_derp_candidate_t *out) {
    if (!out) return false;
    portENTER_CRITICAL(&derp_candidate_mux);
    bool found = derp_candidate_count != 0;
    if (found) *out = derp_candidate_store->ring[derp_candidate_head];
    portEXIT_CRITICAL(&derp_candidate_mux);
    return found;
}
bool microlink_derp_candidate_consume(uint32_t seq) {
    portENTER_CRITICAL(&derp_candidate_mux);
    bool found = derp_candidate_count && derp_candidate_store->ring[derp_candidate_head].seq == seq;
    if (found) {
        derp_candidate_head = (derp_candidate_head + 1) % MICROLINK_DERP_CANDIDATE_CAPACITY;
        --derp_candidate_count;
    }
    portEXIT_CRITICAL(&derp_candidate_mux);
    return found;
}
bool microlink_derp_candidate_get_last_failure(microlink_derp_candidate_t *out) {
    if (!out) return false;
    portENTER_CRITICAL(&derp_candidate_mux);
    bool found = derp_candidate_has_failure;
    if (found) *out = derp_candidate_store->failure;
    portEXIT_CRITICAL(&derp_candidate_mux);
    return found;
}
void microlink_derp_candidate_get_stats(microlink_derp_candidate_stats_t *out) {
    if (!out) return;
    portENTER_CRITICAL(&derp_candidate_mux);
    *out = (microlink_derp_candidate_stats_t){
        .version = MICROLINK_DERP_CANDIDATE_VERSION,
        .capacity = derp_candidate_store ? MICROLINK_DERP_CANDIDATE_CAPACITY : 0,
        .pending = derp_candidate_count, .produced = derp_candidate_seq,
        .dropped = derp_candidate_dropped, .attempts = derp_candidate_attempts,
        .allocation_failures = derp_candidate_allocation_failures};
    portEXIT_CRITICAL(&derp_candidate_mux);
}
static uint32_t derp_candidate_begin_attempt(void) {
    int saved_errno = errno;
    /* Only the DERP owner calls this, once per derp_connect_once. Allocation
     * is attempted only once per boot, outside the short publication lock.
     * No internal fallback on S31: diagnostics must not compete with TLS/DMA. */
    if (!derp_candidate_allocation_attempted) {
        derp_candidate_allocation_attempted = true;
#if CONFIG_IDF_TARGET_ESP32S31
        derp_candidate_store_t *store = (derp_candidate_store_t *)heap_caps_calloc(1, sizeof(*store),
            MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
#else
        derp_candidate_store_t *store = (derp_candidate_store_t *)ml_psram_calloc(1, sizeof(*store));
#endif
        portENTER_CRITICAL(&derp_candidate_mux);
        derp_candidate_store = store;
        if (!store) ++derp_candidate_allocation_failures;
        portEXIT_CRITICAL(&derp_candidate_mux);
    }
    portENTER_CRITICAL(&derp_candidate_mux);
    uint32_t attempt = ++derp_candidate_attempts;
    portEXIT_CRITICAL(&derp_candidate_mux);
    errno = saved_errno;
    return attempt;
}
static void derp_candidate_note(uint32_t attempt, uint16_t region, uint16_t node,
        uint16_t port, uint8_t source, const char *host, int family,
        const struct sockaddr *addr, uint8_t stage, int result, int error,
        bool errno_valid, uint64_t started_ms) {
    int saved_errno = errno;
    microlink_derp_candidate_t event = {0};
    event.version = MICROLINK_DERP_CANDIDATE_VERSION;
    event.attempt_id = attempt;
    event.monotonic_ms = ml_get_time_ms();
    event.elapsed_ms = (uint32_t)(event.monotonic_ms - started_ms);
    event.region = region; event.node_index = node; event.port = port;
    event.source = source; event.stage = stage; event.result = result;
    event.error = errno_valid ? error : 0; event.errno_valid = errno_valid;
    event.family = family == AF_INET ? 4 : family == AF_INET6 ? 6 : 0;
    if (addr && family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)addr;
        memcpy(event.address, &a->sin_addr, 4); event.port = ntohs(a->sin_port);
    } else if (addr && family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)addr;
        memcpy(event.address, &a->sin6_addr, 16); event.port = ntohs(a->sin6_port);
    }
    if (host) {
        while (event.candidate_len < sizeof(event.candidate) - 1 && host[event.candidate_len]) {
            event.candidate[event.candidate_len] = host[event.candidate_len];
            ++event.candidate_len;
        }
        event.candidate_truncated = host[event.candidate_len] != 0;
    }
    bool failed = (stage == MICROLINK_DERP_LOOKUP_RESULT && result != 0) ||
        ((stage == MICROLINK_DERP_SOCKET_RESULT || stage == MICROLINK_DERP_CONNECT_RESULT) && result < 0);
    portENTER_CRITICAL(&derp_candidate_mux);
    event.seq = ++derp_candidate_seq;
    if (failed && derp_candidate_store) { derp_candidate_store->failure = event; derp_candidate_has_failure = true; }
    if (derp_candidate_store && derp_candidate_count < MICROLINK_DERP_CANDIDATE_CAPACITY) {
        derp_candidate_store->ring[(derp_candidate_head + derp_candidate_count) % MICROLINK_DERP_CANDIDATE_CAPACITY] = event;
        ++derp_candidate_count;
    } else ++derp_candidate_dropped;
    portEXIT_CRITICAL(&derp_candidate_mux);
    errno = saved_errno;
}

/* Single DERP TLS/BIO owner; numeric context only, no private ABI change.
 * Stages: map=1 DNS=2 TCP=3 TLSSetup=4 TLSHandshake=5 UpgradeWrite=6
 * UpgradeRead=7 UpgradeStatus=8 ServerKey=9 ClientInfo=10 ServerInfo=11
 * PublishReady=12 DataHeader=13 DataBody=14 DataTX=15 RegionChange=16
 * ReconnectEvent=17 Shutdown=18 BIORecv=19. SSL errno is only a hint. */
static uint32_t derp_trace_stage, derp_trace_region;
static int derp_trace_fd = -1;
static uint32_t derp_failure_stage;
static int derp_failure_ret, derp_failure_errno;
static void derp_trace_failure(microlink_t *ml, int ret) {
    int saved_errno = errno;
    derp_failure_stage = derp_trace_stage;
    derp_failure_ret = ret;
    derp_failure_errno = saved_errno;
    wireguardif_derp_note(2, derp_trace_stage, ret, saved_errno,
                         derp_trace_region, derp_trace_fd);
    (void)ml;
    errno = saved_errno;
}
static void derp_trace_disconnect(microlink_t *ml) {
    wireguardif_derp_note(4, derp_failure_stage, derp_failure_ret,
                         derp_failure_errno, derp_trace_region, ml->derp.sockfd);
}

/* Timeout for DERP connection handshake operations */
#define DERP_CONNECT_TIMEOUT_MS  10000

/* ============================================================================
 * Custom BIO callbacks for non-blocking TLS I/O
 *
 * These wrap lwIP recv/send with guaranteed timeout behavior.
 * We don't trust mbedtls_net_recv_timeout on lwIP because lwIP's select()
 * can sometimes block indefinitely on ESP32.
 * ========================================================================== */

/**
 * Custom recv with timeout for mbedtls BIO.
 * Uses SO_RCVTIMEO on the socket as the timeout mechanism (simpler than select).
 * Returns bytes read, or MBEDTLS_ERR_SSL_TIMEOUT, MBEDTLS_ERR_SSL_WANT_READ.
 */
static int ml_derp_bio_recv_timeout(void *ctx, unsigned char *buf, size_t len,
                                      uint32_t timeout) {
    int fd = *(int *)ctx;
    if (fd < 0) return MBEDTLS_ERR_NET_INVALID_CONTEXT;

    /* Set SO_RCVTIMEO to the requested timeout.
     * If timeout is 0 (mbedTLS default = "no timeout"), use 10s as a sane
     * default to avoid indefinite blocking on AT sockets. */
    uint32_t effective_timeout = (timeout > 0) ? timeout : DERP_CONNECT_TIMEOUT_MS;
    struct timeval tv;
    tv.tv_sec = effective_timeout / 1000;
    tv.tv_usec = (effective_timeout % 1000) * 1000;
    ml_setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    int ret = (int)ml_read_sock(fd, buf, len);
    int saved_errno = errno;
    wireguardif_rx_socket_note(WG_RX_SOCKET_DERP_TLS, ret, saved_errno, (uint32_t)ml_get_time_ms());
    errno = saved_errno;
    if (ret == 0 || (ret < 0 && saved_errno != EAGAIN &&
        saved_errno != EWOULDBLOCK && saved_errno != EINTR))
        wireguardif_derp_note(2, 19, ret, ret < 0 ? saved_errno : 0, 0, fd);
    if (ret < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return MBEDTLS_ERR_SSL_TIMEOUT;
        }
        if (errno == EPIPE || errno == ECONNRESET) {
            return MBEDTLS_ERR_NET_CONN_RESET;
        }
        if (errno == EINTR) {
            return MBEDTLS_ERR_SSL_WANT_READ;
        }
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
    return ret;
}

/**
 * Custom send for mbedtls BIO.
 */
static int ml_derp_bio_send(void *ctx, const unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    if (fd < 0) return MBEDTLS_ERR_NET_INVALID_CONTEXT;

    int ret = (int)ml_write_sock(fd, buf, len);
    if (ret < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        }
        if (errno == EPIPE || errno == ECONNRESET) {
            return MBEDTLS_ERR_NET_CONN_RESET;
        }
        if (errno == EINTR) {
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        }
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    return ret;
}

/* DERP frame types */
#define DERP_FRAME_SERVER_KEY   0x01
#define DERP_FRAME_CLIENT_INFO  0x02
#define DERP_FRAME_SERVER_INFO  0x03
#define DERP_FRAME_SEND_PACKET  0x04
#define DERP_FRAME_RECV_PACKET  0x05
#define DERP_FRAME_KEEP_ALIVE   0x06
#define DERP_FRAME_NOTE_PREFERRED 0x07
#define DERP_FRAME_PEER_GONE    0x08
#define DERP_FRAME_PING         0x12
#define DERP_FRAME_PONG         0x13

/* DISCO magic bytes: "TS" + sparkles emoji UTF-8 */
static const uint8_t DISCO_MAGIC[6] = { 'T', 'S', 0xf0, 0x9f, 0x92, 0xac };

/* ============================================================================
 * TLS Read/Write Helpers
 * ========================================================================== */

/**
 * Read exactly `len` bytes via TLS with timeout and WANT_READ retry.
 * Returns number of bytes read on success, -1 on error, -2 on timeout.
 */
static int derp_tls_read_all(microlink_t *ml, uint8_t *data, size_t len, int timeout_ms) {
    size_t received = 0;
    uint64_t start_ms = ml_get_time_ms();

    while (received < len) {
        if (timeout_ms > 0 && (ml_get_time_ms() - start_ms) > (uint64_t)timeout_ms) {
            ESP_LOGW(TAG, "derp_tls_read_all timeout (%d/%d bytes in %dms)",
                     (int)received, (int)len, timeout_ms);
            derp_trace_failure(ml, MBEDTLS_ERR_SSL_TIMEOUT);
            return -2;
        }

        int ret = mbedtls_ssl_read(&ml->derp.ssl, data + received, len - received);
        if (ret < 0) {
            if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE ||
                ret == MBEDTLS_ERR_SSL_TIMEOUT) {
                vTaskDelay(pdMS_TO_TICKS(10));
                continue;
            }
            if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
                ESP_LOGW(TAG, "DERP server closed connection");
                derp_trace_failure(ml, ret);
                return -1;
            }
            ESP_LOGE(TAG, "TLS read failed: -0x%04x", -ret);
            derp_trace_failure(ml, ret);
            return -1;
        }
        if (ret == 0) {
            ESP_LOGW(TAG, "TLS connection closed by peer (%d/%d bytes)",
                     (int)received, (int)len);
            derp_trace_failure(ml, ret);
            return -1;
        }
        received += ret;
    }
    return (int)received;
}

/**
 * Read a DERP frame header (5 bytes: type + 4-byte BE length) with timeout.
 */
static esp_err_t derp_recv_frame_header(microlink_t *ml, uint8_t *type,
                                          uint32_t *len, int timeout_ms) {
    uint8_t header[5];
    int ret = derp_tls_read_all(ml, header, 5, timeout_ms);
    if (ret < 0) {
        return (ret == -2) ? ESP_ERR_TIMEOUT : ESP_FAIL;
    }

    *type = header[0];
    *len = ((uint32_t)header[1] << 24) |
           ((uint32_t)header[2] << 16) |
           ((uint32_t)header[3] << 8) |
           (uint32_t)header[4];

    return ESP_OK;
}

/**
 * Write exactly `len` bytes via TLS with WANT_WRITE retry.
 * Returns bytes written on success, -1 on error.
 * No mutex needed — called only from the DERP I/O task.
 */
esp_err_t microlink_set_derp_tx_retry_budget_ms(microlink_t *ml, uint32_t budget_ms) {
    if (!ml || (budget_ms != 500U && budget_ms != 5000U)) return ESP_ERR_INVALID_ARG;
    __atomic_store_n(&ml->derp_tx_retry_cap, budget_ms / 10U, __ATOMIC_RELAXED);
    return ESP_OK;
}
uint32_t microlink_get_derp_tx_retry_budget_ms(const microlink_t *ml) {
    if (!ml) return 500U;
    uint32_t cap = __atomic_load_n(&ml->derp_tx_retry_cap, __ATOMIC_RELAXED);
    return (cap ? cap : 50U) * 10U;
}
static void derp_tx_observe(unsigned stage, int ret) {
    wireguardif_rx_store(WG_RX_DERP_TX_LAST_STAGE, stage);
    wireguardif_rx_store(WG_RX_DERP_TX_LAST_RET, (uint32_t)ret);
    wireguardif_rx_store(WG_RX_DERP_TX_LAST_MS, (uint32_t)ml_get_time_ms());
}
static int derp_tls_write_all(microlink_t *ml, const uint8_t *data, size_t len, unsigned max_retries, unsigned stage) {
    size_t written = 0;
    int retries = 0;


    while (written < len) {
        int ret = mbedtls_ssl_write(&ml->derp.ssl, data + written, len - written);
        if (ret < 0) {
            if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE ||
                ret == MBEDTLS_ERR_SSL_TIMEOUT) {
                wireguardif_rx_count(WG_RX_DERP_TX_WANT);
                derp_tx_observe(stage, ret);
                vTaskDelay(pdMS_TO_TICKS(10));
                if ((unsigned)++retries > max_retries) {
                    wireguardif_rx_count(WG_RX_DERP_TX_RETRY_EXHAUSTED);
                    ESP_LOGW(TAG, "TLS write timeout after %d retries", retries);
                    derp_trace_failure(ml, ret);
                    return -1;
                }
                continue;
            }
            wireguardif_rx_count(WG_RX_DERP_TX_FATAL);
            derp_tx_observe(stage, ret);
            ESP_LOGE(TAG, "TLS write failed: -0x%04x", -ret);
            derp_trace_failure(ml, ret);
            return -1;
        }
        /* Separate fail-closed bugfix: zero with positive remaining length spins forever. */
        if (ret == 0) {
            wireguardif_rx_count(WG_RX_DERP_TX_ZERO);
            derp_tx_observe(stage, ret);
            derp_trace_failure(ml, ret);
            return -1;
        }
        written += ret;
        retries = 0;
    }
    return (int)written;
}

/* Write a complete DERP frame via TLS */
static int derp_write_frame(microlink_t *ml, uint8_t type,
                             const uint8_t *payload, uint32_t len) {
    /* One snapshot per frame; header/body retry counts remain independent. */
    unsigned cap = __atomic_load_n(&ml->derp_tx_retry_cap, __ATOMIC_RELAXED);
    if (!cap) cap = 50U;
    /* 5-byte header: 1 type + 4 length (big-endian) */
    uint8_t header[5];
    header[0] = type;
    header[1] = (len >> 24) & 0xFF;
    header[2] = (len >> 16) & 0xFF;
    header[3] = (len >> 8) & 0xFF;
    header[4] = len & 0xFF;

    if (derp_tls_write_all(ml, header, 5, cap, WG_DERP_TX_HEADER) < 0) return -1;

    if (len > 0 && payload) {
        if (derp_tls_write_all(ml, payload, len, cap, WG_DERP_TX_BODY) < 0) return -1;
    }
    return 0;
}

/* Send a packet to a peer via DERP */
static int derp_send_packet(microlink_t *ml, const uint8_t *dest_key,
                              const uint8_t *data, size_t len) {
    /* SendPacket frame: 32-byte dest key + payload */
    size_t frame_len = 32 + len;
    uint8_t *frame = malloc(frame_len);
    if (!frame) {
        derp_trace_failure(ml, ESP_ERR_NO_MEM);
        wireguardif_tx_packet_note(6, data, len, -1);
        return -1;
    }

    memcpy(frame, dest_key, 32);
    memcpy(frame + 32, data, len);

    int ret = derp_write_frame(ml, DERP_FRAME_SEND_PACKET, frame, frame_len);
    wireguardif_tx_packet_note(6, data, len, ret);
    if (ret < 0) {
        ESP_LOGW(TAG, "derp_send_packet FAILED: dest=%02x%02x%02x%02x len=%d",
                 dest_key[0], dest_key[1], dest_key[2], dest_key[3], (int)len);
    }
    free(frame);
    return ret;
}

/* ============================================================================
 * DERP Frame Reading and Dispatch (runs on DERP I/O task)
 * ========================================================================== */

/* Packet classification */
typedef enum {
    PKT_DISCO,
    PKT_STUN,
    PKT_WIREGUARD,
    PKT_UNKNOWN,
} pkt_type_t;

static pkt_type_t classify_packet(const uint8_t *data, size_t len) {
    if (len >= 20 && (data[0] == 0x00 || data[0] == 0x01) && data[1] == 0x01) {
        return PKT_STUN;
    }
    if (len >= 62 && memcmp(data, DISCO_MAGIC, 6) == 0) {
        return PKT_DISCO;
    }
    if (len >= 4) {
        return PKT_WIREGUARD;
    }
    return PKT_UNKNOWN;
}

static void route_derp_packet(microlink_t *ml, uint8_t *data, size_t len,
                               const uint8_t *src_pubkey) {
    pkt_type_t type = classify_packet(data, len);

    ml_rx_packet_t pkt = {
        .data = data,
        .len = len,
        .via_derp = true,
    };
    memcpy(pkt.src_pubkey, src_pubkey, 32);

    const bool wg_frame = type == PKT_WIREGUARD;
    if (wg_frame) wireguardif_rx_count(WG_RX_DERP_FRAME);
    QueueHandle_t target = (type == PKT_DISCO) ? ml->disco_rx_queue : ml->wg_rx_queue;
    if (xQueueSend(target, &pkt, 0) != pdTRUE) {
        if (wg_frame) wireguardif_rx_count(WG_RX_DERP_DROP);
        free(data);
    } else if (wg_frame) {
        wireguardif_rx_count(WG_RX_DERP_ENQUEUE);
    }
}

/* Dispatch a received DERP frame */
static void dispatch_derp_frame(microlink_t *ml, uint8_t frame_type,
                                 uint8_t *src_key, uint8_t *payload, size_t payload_len) {
    switch (frame_type) {
    case DERP_FRAME_RECV_PACKET:
        if (payload) {
            ESP_LOGI(TAG, "DERP RecvPacket: %d bytes from %02x%02x%02x%02x, hdr=%02x",
                     (int)payload_len,
                     src_key[0], src_key[1], src_key[2], src_key[3],
                     payload_len > 0 ? payload[0] : 0xFF);
            route_derp_packet(ml, payload, payload_len, src_key);
            return;  /* payload ownership transferred */
        }
        break;

    case DERP_FRAME_KEEP_ALIVE:
        ESP_LOGD(TAG, "DERP KeepAlive received");
        break;

    case DERP_FRAME_PING:
        /* Echo ping data back as PONG directly (single-threaded, safe to write) */
        if (payload && payload_len > 0) {
            ESP_LOGD(TAG, "DERP PING received, sending PONG");
            derp_trace_stage = 15;
            if (derp_write_frame(ml, DERP_FRAME_PONG, payload, payload_len) < 0)
                wireguardif_rx_count(WG_RX_DERP_IGNORED_TX_FAIL);
        }
        break;

    case DERP_FRAME_PONG:
        ESP_LOGD(TAG, "DERP PONG received");
        break;

    case DERP_FRAME_PEER_GONE:
        if (payload && payload_len >= 32) {
            ESP_LOGI(TAG, "DERP PeerGone: %02x%02x%02x%02x (len=%d)",
                     payload[0], payload[1], payload[2], payload[3],
                     (int)payload_len);
        }
        break;

    default:
        ESP_LOGD(TAG, "DERP frame type 0x%02x ignored (%d bytes)",
                 frame_type, (int)payload_len);
        break;
    }

    if (payload) free(payload);
}

/**
 * Try to read one DERP frame.
 * Uses mbedtls recv_timeout (100ms) so ssl_read never blocks indefinitely.
 * Returns: 1 = frame read and dispatched, 0 = timeout (no data), <0 = error
 */
static int poll_derp_read(microlink_t *ml) {
    derp_trace_fd = ml->derp.sockfd;
    derp_trace_stage = 13;
    if (!ml->derp.connected || ml->derp.sockfd < 0) { derp_trace_failure(ml, ESP_ERR_INVALID_STATE); return -1; }

    /* Idle polls have no deadline. Once the first byte arrives, the entire
     * frame shares the existing 5s budget; TLS short reads are not errors. */
    if (ml->derp.rx_header_have &&
        esp_timer_get_time() - ml->derp.rx_header_first_us > 5000000) {
        wireguardif_rx_count(WG_RX_HEADER_TIMEOUT);
        derp_trace_failure(ml, MBEDTLS_ERR_SSL_TIMEOUT);
        return -1;
    }
    size_t remaining = sizeof(ml->derp.rx_header) - ml->derp.rx_header_have;
    int n = mbedtls_ssl_read(&ml->derp.ssl,
                            ml->derp.rx_header + ml->derp.rx_header_have, remaining);
    if (n == 0) wireguardif_rx_count(WG_RX_DERP_READ_EOF);
    if (ml->derp.rx_header_have &&
        esp_timer_get_time() - ml->derp.rx_header_first_us > 5000000) {
        wireguardif_rx_count(WG_RX_HEADER_TIMEOUT);
        derp_trace_failure(ml, MBEDTLS_ERR_SSL_TIMEOUT);
        return -1;
    }
    if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE ||
        n == MBEDTLS_ERR_SSL_TIMEOUT) {
        return 0;  /* Preserve partial header across idle polls. */
    }
    if (n <= 0 || (size_t)n > remaining) {
        ESP_LOGW(TAG, "DERP header read error: %d", n);
        derp_trace_failure(ml, n);
        return -1;  /* EOF is fatal, not an idle poll. */
    }
    if (!ml->derp.rx_header_have) ml->derp.rx_header_first_us = esp_timer_get_time();
    ml->derp.rx_header_have += n;
    if (ml->derp.rx_header_have < sizeof(ml->derp.rx_header)) {
        wireguardif_rx_count(WG_RX_HEADER_SHORT_READ);
        return 0;
    }
    if (remaining < sizeof(ml->derp.rx_header)) wireguardif_rx_count(WG_RX_HEADER_RESUMED);
    uint8_t *header = ml->derp.rx_header;
    uint8_t frame_type = header[0];
    uint32_t len = ((uint32_t)header[1] << 24) | ((uint32_t)header[2] << 16) |
                   ((uint32_t)header[3] << 8) | (uint32_t)header[4];
    int64_t frame_start_us = ml->derp.rx_header_first_us;
    ml->derp.rx_header_have = 0;
    ml->derp.rx_header_first_us = 0;

    uint8_t src_key[32] = {0};
    uint8_t *payload = NULL;
    size_t payload_len = 0;

    if (len == 0) {
        dispatch_derp_frame(ml, frame_type, src_key, NULL, 0);
        return 1;
    }

    derp_trace_stage = 14;
    if (len > 65536) {
        ESP_LOGW(TAG, "DERP frame too large: %lu", (unsigned long)len);
        derp_trace_failure(ml, ESP_ERR_INVALID_SIZE);
        return -1;
    }

    /* Read frame payload - we already got the header so payload should follow.
     * Use longer timeout (2s) since we KNOW data is coming. */
    uint8_t *buf = ml_psram_malloc(len);
    if (!buf) { derp_trace_failure(ml, ESP_ERR_NO_MEM); return -1; }

    size_t total_read = 0;
    while (total_read < len) {
        /* One microsecond-resolution 5s budget from the first header byte. */
        if (esp_timer_get_time() - frame_start_us > 5000000) {
            ESP_LOGW(TAG, "DERP payload timeout at %d/%lu bytes",
                     (int)total_read, (unsigned long)len);
            derp_trace_failure(ml, MBEDTLS_ERR_SSL_TIMEOUT);
            free(buf);
            return -1;
        }
        n = mbedtls_ssl_read(&ml->derp.ssl, buf + total_read, len - total_read);
        if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE ||
            n == MBEDTLS_ERR_SSL_TIMEOUT) {
            vTaskDelay(pdMS_TO_TICKS(5));
            continue;
        }
        if (n <= 0) {
            if (n == 0) wireguardif_rx_count(WG_RX_DERP_READ_EOF);
            ESP_LOGW(TAG, "DERP payload read error: %d (0x%04x) at %d/%lu bytes",
                     n, n < 0 ? -n : 0, (int)total_read, (unsigned long)len);
            derp_trace_failure(ml, n);
            free(buf);
            return n < 0 ? n : -1;  /* EOF cannot resume a consumed frame. */
        }
        total_read += n;
        /* A final positive TLS read can itself cross the deadline. */
        if (esp_timer_get_time() - frame_start_us > 5000000) {
            ESP_LOGW(TAG, "DERP payload deadline exceeded after read");
            derp_trace_failure(ml, MBEDTLS_ERR_SSL_TIMEOUT);
            free(buf);
            return -1;
        }
    }

    /* For RecvPacket (0x05): first 32 bytes are sender's public key */
    if (frame_type == DERP_FRAME_RECV_PACKET && len > 32) {
        memcpy(src_key, buf, 32);
        payload = malloc(len - 32);
        if (payload) {
            memcpy(payload, buf + 32, len - 32);
            payload_len = len - 32;
        }
        free(buf);
    } else {
        payload = buf;
        payload_len = len;
    }

    dispatch_derp_frame(ml, frame_type, src_key, payload, payload_len);
    return 1;
}

/* ============================================================================
 * DERP TX Queue Processing
 * ========================================================================== */

/* Queue a packet for DERP TX with backpressure */
esp_err_t ml_derp_queue_send(microlink_t *ml, const uint8_t *dest_key,
                              const uint8_t *data, size_t len) {
    if (!ml || !dest_key || !data || len == 0) {
        wireguardif_tx_packet_note(4, data, len, ESP_ERR_INVALID_ARG);
        return ESP_ERR_INVALID_ARG;
    }

    uint8_t *pkt_data = malloc(len);
    if (!pkt_data) {
        wireguardif_tx_packet_note(4, data, len, ESP_ERR_NO_MEM);
        return ESP_ERR_NO_MEM;
    }
    memcpy(pkt_data, data, len);

    ml_derp_tx_item_t item = {
        .data = pkt_data,
        .len = len,
        .frame_type = DERP_FRAME_SEND_PACKET,
    };
    memcpy(item.dest_pubkey, dest_key, 32);

    /* WG handshake packets (type 1=init, 2=response) get priority — front of queue.
     * This ensures handshake responses aren't delayed behind DISCO pings. */
    bool is_wg_handshake = (len >= 4 && (data[0] == 0x01 || data[0] == 0x02));

    /* Try to send to queue */
    if ((is_wg_handshake ? xQueueSendToFront(ml->derp_tx_queue, &item, 0)
                         : xQueueSend(ml->derp_tx_queue, &item, 0)) == pdTRUE) {
        wireguardif_tx_packet_note(4, data, len, ESP_OK);
        return ESP_OK;
    }

    /* Queue full - backpressure: drop oldest, retry up to 3 times */
    for (int i = 0; i < 3; i++) {
        ml_derp_tx_item_t dropped;
        if (xQueueReceive(ml->derp_tx_queue, &dropped, 0) == pdTRUE) {
            if (dropped.frame_type == DERP_FRAME_SEND_PACKET)
                wireguardif_tx_packet_note(5, dropped.data, dropped.len, 2);
            free(dropped.data);  /* Drop oldest */
        }
        if (xQueueSend(ml->derp_tx_queue, &item, 0) == pdTRUE) {
            wireguardif_tx_packet_note(4, data, len, ESP_OK);
        return ESP_OK;
        }
    }

    /* Still full after 3 attempts, drop new packet */
    free(pkt_data);
    wireguardif_tx_packet_note(4, data, len, ESP_ERR_TIMEOUT);
    return ESP_ERR_TIMEOUT;
}

/* ============================================================================
 * Unified DERP I/O Task
 * ========================================================================== */

/* A registration alone is insufficient: relay selection must come from a
 * successfully authenticated MapResponse. Keep request bits pending while
 * these prerequisites are absent, including during coordinator recovery. */
/* Caller holds derp_map_lock, including the count check. */
static bool derp_coord_ready_locked(microlink_t *ml) {
    EventBits_t bits = xEventGroupGetBits(ml->events);
    return (bits & ML_EVT_COORD_REGISTERED) && !(bits & ML_EVT_SHUTDOWN_REQUEST) &&
           ml->derp_region_count > 0;
}

static bool derp_coord_ready(microlink_t *ml) {
    /* Missing mutex in partial-init/selftest fixtures is fail-closed. */
    if (!ml->derp_map_lock || !ml->events) return false;
    if (xSemaphoreTake(ml->derp_map_lock, portMAX_DELAY) != pdTRUE) return false;
    bool ready = derp_coord_ready_locked(ml);
    xSemaphoreGive(ml->derp_map_lock);
    return ready;
}

static uint16_t derp_desired_region_locked(microlink_t *ml) {
    uint16_t requested = ml->priority_peer_derp_region ?
                         ml->priority_peer_derp_region : ml->derp_home_region;
    for (int i = 0; requested && i < ml->derp_region_count; ++i) {
        const ml_derp_region_t *region = &ml->derp_regions[i];
        if (region->region_id != requested) continue;
        for (int n = 0; n < region->node_count; ++n) {
            if (!region->nodes[n].stun_only && region->nodes[n].hostname[0]) return requested;
        }
        break;
    }
    /* Priority-peer selection remains fail-closed if missing from the map.
     * For a missing/unspecified home region, the existing default-host path
     * really connects to ML_DERP_REGION, not the unavailable requested ID. */
    return ml->priority_peer_derp_region ? requested : ML_DERP_REGION;
}

static bool derp_desired_region(microlink_t *ml, uint16_t *desired) {
    if (!ml->derp_map_lock || !ml->events) return false;
    if (xSemaphoreTake(ml->derp_map_lock, portMAX_DELAY) != pdTRUE) return false;
    bool ready = derp_coord_ready_locked(ml);
    if (ready) *desired = derp_desired_region_locked(ml);
    xSemaphoreGive(ml->derp_map_lock);
    return ready;
}

static void derp_task_exit(microlink_t *ml) {
    wireguardif_derp_note(4, 18, 0, 0, ml->derp.connected_region, ml->derp.sockfd);
    ml_derp_disconnect(ml); /* TLS free and TX queue drain precede EXITED. */
#if CONFIG_IDF_TARGET_ESP32S31
    ESP_LOGI(TAG, "DERP I/O task exiting");
    EventGroupHandle_t events = ml->events;
    xEventGroupSetBits(events, ML_EVT_DERP_TX_EXITED);
    /* Never touch ml after publication. The external stop owner joins/frees us.
     * No vTaskDeleteWithCaps(NULL): its cleanup task can abort under low memory. */
    for (;;) vTaskDelay(portMAX_DELAY);
#else
    ml->derp_tx_task = NULL;
    xEventGroupSetBits(ml->events, ML_EVT_DERP_TX_EXITED);
    ESP_LOGI(TAG, "DERP I/O task exiting");
    vTaskDelete(NULL);
#endif
}

void ml_derp_tx_task(void *arg) {
    microlink_t *ml = (microlink_t *)arg;
#if CONFIG_IDF_TARGET_ESP32S31
    uint32_t stack_marker = 0;
    ml_derp_stack_note_running(&stack_marker);
#endif
    ESP_LOGI(TAG, "DERP I/O task started (Core %d)", xPortGetCoreID());

    uint32_t frames_rx = 0;
    uint32_t frames_tx = 0;
    uint64_t last_status_ms = 0;
    uint32_t loop_count = 0;
    uint64_t last_heartbeat_ms = 0;
    uint64_t connected_since_ms = 0;
    bool coord_blocked = false;
    bool verbose_phase = false;  /* verbose logging for first 15s after connect */
    ml->derp.connected_region = 0;

    while (!(xEventGroupGetBits(ml->events) & ML_EVT_SHUTDOWN_REQUEST)) {
        loop_count++;
        uint64_t loop_start = ml_get_time_ms();

        /* Unconditional heartbeat - proves task is alive */
        if (loop_start - last_heartbeat_ms > 5000) {
            ESP_LOGW(TAG, "HEARTBEAT: loop=%lu conn=%d rx=%lu tx=%lu stack_free=%lu",
                     (unsigned long)loop_count, ml->derp.connected,
                     (unsigned long)frames_rx, (unsigned long)frames_tx,
                     (unsigned long)uxTaskGetStackHighWaterMark(NULL));
            last_heartbeat_ms = loop_start;
        }

        /* ---- Periodic status logging (always, even when disconnected) ---- */
        {
            uint64_t now_ms = loop_start;
            if (now_ms - last_status_ms > 10000) {
                ESP_LOGI(TAG, "DERP status: connected=%d fd=%d rx=%lu tx=%lu loops=%lu",
                         ml->derp.connected, ml->derp.sockfd,
                         (unsigned long)frames_rx, (unsigned long)frames_tx,
                         (unsigned long)loop_count);
                last_status_ms = now_ms;
            }
        }

        /* Only this owner may switch physical relay connections. A late
         * priority-peer/home update must not leave the old relay connected. */
        uint16_t desired_region = 0;
        if (ml->derp.connected && derp_desired_region(ml, &desired_region) &&
            ml->derp.connected_region != desired_region) {
            ESP_LOGI(TAG, "DERP region change: connected=%u desired=%u",
                     ml->derp.connected_region, desired_region);
            wireguardif_derp_note(5, 16, 0, 0, desired_region, ml->derp.sockfd);
            ml->derp_node_cursor = 0;
            xEventGroupSetBits(ml->events, ML_EVT_DERP_RECONNECT);
        }

        /* ---- Handle pending connect/reconnect only after authenticated map ---- */
        {
            EventBits_t bits = xEventGroupGetBits(ml->events);
            EventBits_t requests = bits & (ML_EVT_DERP_CONNECT_REQ | ML_EVT_DERP_RECONNECT);
            bool ready = requests ? derp_coord_ready(ml) : true;
            if (requests && !ready && !coord_blocked)
                wireguardif_derp_note(6, 1, ESP_ERR_INVALID_STATE, 0, 0, ml->derp.sockfd);
            coord_blocked = requests && !ready;
            if (requests && ready &&
                ((requests & ML_EVT_DERP_RECONNECT) || !ml->derp.connected)) {
                xEventGroupClearBits(ml->events, requests);
                if (requests & ML_EVT_DERP_RECONNECT) {
                    ESP_LOGW(TAG, "DERP reconnect requested (was %s)",
                             ml->derp.connected ? "connected" : "disconnected");
                    wireguardif_derp_note(5, 17, 0, 0, ml->derp.connected_region, ml->derp.sockfd);
                    ml_derp_disconnect(ml);
                    verbose_phase = false;
                    vTaskDelay(pdMS_TO_TICKS(1000));
                }
                /* Retry up to 3 times with 2s backoff */
                for (int attempt = 0; attempt < 3 && !ml->derp.connected; attempt++) {
                    if (attempt > 0) {
                        ESP_LOGW(TAG, "DERP connect retry %d/3 in 2s...", attempt + 1);
                        vTaskDelay(pdMS_TO_TICKS(2000));
                    } else {
                        ESP_LOGI(TAG, "DERP connect requested, connecting from I/O task");
                    }
                    if (!derp_coord_ready(ml)) {
                        xEventGroupSetBits(ml->events, requests);
                        break;
                    }
                    if (ml_derp_connect(ml) == ESP_OK) {
                        connected_since_ms = ml_get_time_ms();
                        verbose_phase = true;
                        break;
                    }
                    ESP_LOGW(TAG, "DERP connect attempt %d failed", attempt + 1);
                }
                /* Readiness can disappear during the final TLS attempt too.
                 * Do not lose a request just because the coordinator is
                 * recovering when that attempt returns. */
                if (!derp_coord_ready(ml)) xEventGroupSetBits(ml->events, requests);
            }
        }

        /* Disable verbose logging after 15s */
        if (verbose_phase && ml_get_time_ms() - connected_since_ms > 15000) {
            verbose_phase = false;
        }

        if (!ml->derp.connected) {
            /* Recover after a transient DNS/TCP/TLS outage; owner task only. */
            if (derp_coord_ready(ml) && ml_get_time_ms() - connected_since_ms > 30000) {
                connected_since_ms = ml_get_time_ms();
                xEventGroupSetBits(ml->events, ML_EVT_DERP_CONNECT_REQ);
            }
            /* Not connected - just wait and check again */
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }

        /* ---- Phase 1: Drain TX queue FIRST (prioritize outgoing) ---- */
        {
            for (int tx_count = 0; tx_count < 8; tx_count++) {
                ml_derp_tx_item_t item;
                if (xQueueReceive(ml->derp_tx_queue, &item, 0) != pdTRUE) {
                    break;
                }
                if (item.frame_type == DERP_FRAME_SEND_PACKET)
                    wireguardif_tx_packet_note(5, item.data, item.len, ml->derp.connected ? 0 : 1);
                if (!ml->derp.connected) {
                    free(item.data);
                    continue;
                }
                derp_trace_fd = ml->derp.sockfd;
                derp_trace_stage = 15;
                int ret;
                if (item.frame_type == DERP_FRAME_SEND_PACKET) {
                    ESP_LOGI(TAG, "DERP TX: SendPacket %d bytes, dest=%02x%02x%02x%02x, hdr=%02x",
                             (int)item.len, item.dest_pubkey[0], item.dest_pubkey[1],
                             item.dest_pubkey[2], item.dest_pubkey[3],
                             item.data[0]);
                    ret = derp_send_packet(ml, item.dest_pubkey, item.data, item.len);
                } else {
                    ret = derp_write_frame(ml, item.frame_type, item.data, item.len);
                }
                if (ret < 0) {
                    ESP_LOGW(TAG, "DERP write failed");
                    derp_trace_disconnect(ml);
                    ml_derp_disconnect(ml);
                    xEventGroupSetBits(ml->events, ML_EVT_DERP_RECONNECT);
                } else {
                    frames_tx++;
                }
                free(item.data);
            }
        }

        if (!ml->derp.connected) continue;

        /* ---- Phase 2: Poll for incoming DERP frames ---- */
        {
            int burst;
            for (burst = 0; burst < 4; burst++) {
                int ret = poll_derp_read(ml);
                if (ret > 0) {
                    frames_rx++;
                    ml->derp.last_recv_ms = ml_get_time_ms();
                } else if (ret == 0) {
                    break;  /* No more data / timeout */
                } else {
                    ESP_LOGW(TAG, "DERP read error: %d", ret);
                    derp_trace_disconnect(ml);
                    ml_derp_disconnect(ml);
                    xEventGroupSetBits(ml->events, ML_EVT_DERP_RECONNECT);
                    break;
                }
            }
        }

        /* Yield briefly */
        vTaskDelay(pdMS_TO_TICKS(1));
    }

    derp_task_exit(ml);
}

/* ============================================================================
 * DERP Connection Management (called from DERP owner task)
 * ========================================================================== */

/* Match Tailscale CertName sha256-raw: against the full leaf DER certificate.
 * This pin replaces CA/name trust only when explicitly supplied by the
 * Noise-authenticated control-plane map. InsecureForTests is never honored. */
static int verify_derp_pin(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags) {
    if (depth != 0) { *flags = 0; return 0; }
    uint8_t digest[32]; size_t length = 0;
    if (psa_hash_compute(PSA_ALG_SHA_256, crt->raw.p, crt->raw.len,
                         digest, sizeof(digest), &length) != PSA_SUCCESS || length != 32 ||
        memcmp(digest, ctx, 32) != 0) {
        *flags = MBEDTLS_X509_BADCERT_OTHER;
    } else { *flags = 0; }
    return 0;
}

esp_err_t ml_derp_pin_selftest(void) {
    uint8_t pin[32] = {0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
                      0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
    mbedtls_x509_crt cert = {0};
    cert.raw.p = (unsigned char *)"abc";
    cert.raw.len = 3;
    uint32_t flags = MBEDTLS_X509_BADCERT_NOT_TRUSTED;
    verify_derp_pin(pin, &cert, 0, &flags);
    if (flags != 0) return ESP_FAIL;
    pin[0] ^= 1;
    verify_derp_pin(pin, &cert, 0, &flags);
    return flags == MBEDTLS_X509_BADCERT_OTHER ? ESP_OK : ESP_FAIL;
}

static esp_err_t derp_connect_once(microlink_t *ml) {
    const uint32_t candidate_attempt = derp_candidate_begin_attempt();
    uint16_t candidate_node = UINT16_MAX;
    /* Determine DERP host/port from DERPMap with node failover.
     * Always start from node 0 (the first/preferred node in the DERPMap).
     * Only rotate to a different node after a SUCCESSFUL connection drops,
     * NOT on connection failure (to avoid bouncing between nodes). */
    derp_trace_stage = 1;
    derp_trace_fd = -1;
    derp_trace_region = 0;
    derp_failure_stage = 0;
    wireguardif_derp_note(1, 1, 0, 0, 0, ml->derp.sockfd);
    const char *derp_host = ML_DERP_HOST;
    int derp_port = ML_DERP_PORT;
    const ml_derp_node_t *selected_node = NULL;
    ml_derp_node_t selected_snapshot;
    if (!ml->derp_map_lock || !ml->events ||
        xSemaphoreTake(ml->derp_map_lock, portMAX_DELAY) != pdTRUE) { derp_trace_failure(ml, ESP_ERR_INVALID_STATE); return ESP_ERR_INVALID_STATE; }
    if (!derp_coord_ready_locked(ml)) {
        xSemaphoreGive(ml->derp_map_lock);
        derp_trace_failure(ml, ESP_ERR_INVALID_STATE);
        return ESP_ERR_INVALID_STATE;
    }
    uint16_t region = ml->priority_peer_derp_region ? ml->priority_peer_derp_region : ml->derp_home_region;

    if (ml->derp_region_count > 0 && region > 0) {
        for (int i = 0; i < ml->derp_region_count; i++) {
            if (ml->derp_regions[i].region_id == region) {
                /* Always use the first non-stun-only node (preferred node).
                 * This ensures we connect to the same node as most peers. */
                for (int attempt = 0; attempt < ml->derp_regions[i].node_count; attempt++) {
                    int candidate = (attempt + ml->derp_node_cursor) % ml->derp_regions[i].node_count;
                    if (!ml->derp_regions[i].nodes[candidate].stun_only &&
                        ml->derp_regions[i].nodes[candidate].hostname[0]) {
                        selected_node = &ml->derp_regions[i].nodes[candidate];
                        candidate_node = (uint16_t)candidate;
                        derp_host = selected_node->hostname;
                        if (ml->derp_regions[i].nodes[candidate].derp_port > 0) {
                            derp_port = ml->derp_regions[i].nodes[candidate].derp_port;
                        }
                        break;
                    }
                }
                break;
            }
        }
    }

    bool priority_missing = ml->priority_peer_derp_region && !selected_node;
    const uint16_t actual_region = selected_node ? region : ML_DERP_REGION;
    if (selected_node) {
        /* TLS/DNS may block while coord receives another MapResponse. Do not
         * keep hostname/certificate/address pointers into its mutable map. */
        selected_snapshot = *selected_node;
        selected_node = &selected_snapshot;
        derp_host = selected_node->hostname;
    }
    xSemaphoreGive(ml->derp_map_lock);
    derp_trace_region = priority_missing ? region : actual_region;
    if (priority_missing) {
        ESP_LOGE(TAG, "Priority peer relay absent from authenticated DERPMap");
        if (!derp_failure_stage) derp_trace_failure(ml, ESP_FAIL);
        return ESP_FAIL;
    }
    /* All subsequent hostname/certificate/address reads are from the local
     * snapshot; never hold the publication mutex across DNS, TCP or TLS. */
    const char *cert_name = selected_node && selected_node->cert_name[0] ? selected_node->cert_name : derp_host;
    bool pinned = strncmp(cert_name, "sha256-raw:", 11) == 0;
    if (pinned) {
        const char *hex = cert_name + 11;
        if (strlen(hex) != 64 || strspn(hex, "0123456789abcdefABCDEF") != 64) { derp_trace_stage = 4; derp_trace_failure(ml, ESP_FAIL); return ESP_FAIL; }
        for (int i = 0; i < 32; ++i) {
            char byte[3] = {hex[2*i], hex[2*i+1], 0};
            ml->derp.cert_pin[i] = (uint8_t)strtoul(byte, NULL, 16);
        }
    }
    ESP_LOGI("Quota-Relay", "region=%u certificate_pin=%d", actual_region, pinned);
    int64_t t_derp_start = esp_timer_get_time();

    ESP_LOGI(TAG, "Connecting to DERP %s:%d (region %d)",
             derp_host, derp_port, actual_region);

    /* Dial explicit map addresses first; HostName/CertName remain TLS identity.
     * An explicit family value (including "none") disables DNS for that family. */
    const char *hosts[3] = {NULL, NULL, NULL};
    int families[3] = {AF_INET, AF_INET6, AF_UNSPEC};
    if (selected_node) {
        hosts[0] = selected_node->ipv4[0] ? selected_node->ipv4 : NULL;
        hosts[1] = selected_node->ipv6[0] ? selected_node->ipv6 : NULL;
        if (!selected_node->ipv4[0] || !selected_node->ipv6[0]) {
            hosts[2] = derp_host;
            families[2] = selected_node->ipv4[0] ? AF_INET6 :
                          selected_node->ipv6[0] ? AF_INET : AF_UNSPEC;
        }
    } else hosts[2] = derp_host;
    int sock = -1;
    for (int h = 0; h < 3 && sock < 0; ++h) {
        if (!hosts[h] || strcmp(hosts[h], "none") == 0) continue;
        struct addrinfo hints = {.ai_family = families[h], .ai_socktype = SOCK_STREAM};
        if (h < 2) hints.ai_flags = AI_NUMERICHOST;
        struct addrinfo *res = NULL;
        char port_str[6]; snprintf(port_str, sizeof(port_str), "%d", derp_port);
        derp_trace_stage = 2;
        uint64_t lookup_started = ml_get_time_ms();
        int dns_ret = ml_getaddrinfo(hosts[h], port_str, &hints, &res);
        int dns_errno = errno;
        bool dns_errno_valid = false;
#ifdef EAI_SYSTEM
        dns_errno_valid = dns_ret == EAI_SYSTEM;
#endif
        derp_candidate_note(candidate_attempt, actual_region, candidate_node, derp_port,
            h + 1, hosts[h], hints.ai_family, NULL, MICROLINK_DERP_LOOKUP_RESULT,
            dns_ret, dns_errno, dns_errno_valid, lookup_started);
        if (dns_ret != 0 || !res) { derp_trace_failure(ml, dns_ret ? dns_ret : ESP_FAIL); continue; }
        for (struct addrinfo *ai = res; ai && sock < 0; ai = ai->ai_next) {
            derp_trace_stage = 3;
            uint64_t socket_started = ml_get_time_ms();
            int candidate = ml_socket(ai->ai_family, SOCK_STREAM, 0);
            int socket_errno = errno;
            derp_candidate_note(candidate_attempt, actual_region, candidate_node, derp_port,
                h + 1, hosts[h], ai->ai_family, ai->ai_addr, MICROLINK_DERP_SOCKET_RESULT,
                candidate, candidate < 0 ? socket_errno : 0, true, socket_started);
            if (candidate < 0) { derp_trace_failure(ml, candidate); continue; }
            struct timeval tv = {.tv_sec = 5, .tv_usec = 0};
            ml_setsockopt(candidate, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            ml_setsockopt(candidate, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            derp_trace_fd = candidate;
            uint64_t connect_started = ml_get_time_ms();
            derp_candidate_note(candidate_attempt, actual_region, candidate_node, derp_port,
                h + 1, hosts[h], ai->ai_family, ai->ai_addr, MICROLINK_DERP_CONNECT_BEGIN,
                0, 0, false, connect_started);
            int tcp_ret = ml_connect(candidate, ai->ai_addr, ai->ai_addrlen);
            int tcp_errno = errno;
            derp_candidate_note(candidate_attempt, actual_region, candidate_node, derp_port,
                h + 1, hosts[h], ai->ai_family, ai->ai_addr, MICROLINK_DERP_CONNECT_RESULT,
                tcp_ret, tcp_ret < 0 ? tcp_errno : 0, true, connect_started);
            if (tcp_ret == 0) sock = candidate;
            else { derp_trace_failure(ml, tcp_ret); ml_close_sock(candidate); derp_trace_fd = -1; }
        }
        ml_freeaddrinfo(res);
    }
    if (sock < 0) {
        ESP_LOGE(TAG, "DERP address candidates exhausted (region %u)", region);
        if (!derp_failure_stage) derp_trace_failure(ml, ESP_FAIL);
        return ESP_FAIL;
    }
    int64_t t_derp_dns = t_derp_start;

    int64_t t_derp_tcp = esp_timer_get_time();
    ESP_LOGI(TAG, "[TIMING] DERP TCP connect: %lld ms", (t_derp_tcp - t_derp_dns) / 1000);

    derp_trace_fd = sock;
    derp_failure_stage = 0;
    derp_trace_stage = 4;
    /* TLS setup */
    mbedtls_ssl_init(&ml->derp.ssl);
    mbedtls_ssl_config_init(&ml->derp.ssl_conf);

    int ret = mbedtls_ssl_config_defaults(&ml->derp.ssl_conf,
                                          MBEDTLS_SSL_IS_CLIENT,
                                          MBEDTLS_SSL_TRANSPORT_STREAM,
                                          MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret == 0) ret = esp_crt_bundle_attach(&ml->derp.ssl_conf);
    if (ret != 0) {
        ESP_LOGE(TAG, "TLS certificate verification setup failed");
        if (!derp_failure_stage) derp_trace_failure(ml, ret);
        ml_close_sock(sock);
        ml->derp.sockfd = -1;
        return ESP_FAIL;
    }
    if (pinned) mbedtls_ssl_conf_verify(&ml->derp.ssl_conf, verify_derp_pin, ml->derp.cert_pin);
    mbedtls_ssl_conf_authmode(&ml->derp.ssl_conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_read_timeout(&ml->derp.ssl_conf, DERP_CONNECT_TIMEOUT_MS);

    ret = mbedtls_ssl_setup(&ml->derp.ssl, &ml->derp.ssl_conf);
    if (ret == 0) ret = mbedtls_ssl_set_hostname(&ml->derp.ssl, pinned ? derp_host : cert_name);
    if (ret != 0) {
        ESP_LOGE(TAG, "TLS hostname verification setup failed");
        if (!derp_failure_stage) derp_trace_failure(ml, ret);
        ml_close_sock(sock);
        ml->derp.sockfd = -1;
        return ESP_FAIL;
    }
    /* Store socket fd BEFORE setting bio.
     * Use custom BIO callbacks that route through ml_read_sock/ml_write_sock,
     * which transparently support both lwIP and AT socket backends.
     * Timeout is handled via SO_RCVTIMEO. */
    ml->derp.sockfd = sock;
    mbedtls_ssl_set_bio(&ml->derp.ssl, &ml->derp.sockfd,
                         ml_derp_bio_send, NULL, ml_derp_bio_recv_timeout);

    derp_failure_stage = 0;
    derp_trace_stage = 5;
    /* TLS handshake - socket has 10s SO_RCVTIMEO from connect phase. */
    while ((ret = mbedtls_ssl_handshake(&ml->derp.ssl)) != 0) {
        if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
            continue;
        }
        char err_buf[128];
        mbedtls_strerror(ret, err_buf, sizeof(err_buf));
        ESP_LOGE(TAG, "TLS handshake failed: %s", err_buf);
        if (!derp_failure_stage) derp_trace_failure(ml, ret);
        ml_close_sock(sock);
        ml->derp.sockfd = -1;
        return ESP_FAIL;
    }

    int64_t t_derp_tls = esp_timer_get_time();
    ESP_LOGI(TAG, "[TIMING] DERP TLS handshake: %lld ms", (t_derp_tls - t_derp_tcp) / 1000);
    ESP_LOGI(TAG, "TLS connected to DERP");

    /* HTTP Upgrade: GET /derp with Upgrade: DERP header */
    char upgrade_req[512];
    snprintf(upgrade_req, sizeof(upgrade_req),
             "GET /derp HTTP/1.1\r\n"
             "Host: %s\r\n"
             "Connection: Upgrade\r\n"
             "Upgrade: DERP\r\n"
             "\r\n",
             derp_host);

    derp_failure_stage = 0;
    derp_trace_stage = 6;
    ret = mbedtls_ssl_write(&ml->derp.ssl, (const uint8_t *)upgrade_req, strlen(upgrade_req));
    if (ret < 0 || (size_t)ret != strlen(upgrade_req)) {
        wireguardif_rx_count(WG_RX_DERP_UPGRADE_SHORT_ERROR);
        derp_tx_observe(WG_DERP_TX_HTTP_UPGRADE, ret);
        derp_trace_failure(ml, ret);
    }
    if (ret < 0) {
        ESP_LOGE(TAG, "Failed to send HTTP upgrade");
        if (!derp_failure_stage) derp_trace_failure(ml, ret);
        ml_close_sock(sock);
        ml->derp.sockfd = -1;
        return ESP_FAIL;
    }

    derp_failure_stage = 0;
    derp_trace_stage = 7;
    /* Read HTTP response byte-by-byte until \r\n\r\n to avoid over-reading
     * into the DERP binary frame stream (matching v1 approach) */
    {
        uint8_t resp_buf[512];
        int resp_len = 0;
        bool found_end = false;
        uint64_t http_start = ml_get_time_ms();

        while (resp_len < (int)sizeof(resp_buf) - 1) {
            if (ml_get_time_ms() - http_start > DERP_CONNECT_TIMEOUT_MS) {
                ESP_LOGE(TAG, "HTTP upgrade response timeout");
                if (!derp_failure_stage) derp_trace_failure(ml, MBEDTLS_ERR_SSL_TIMEOUT);
                ml_close_sock(sock);
                ml->derp.sockfd = -1;
                return ESP_FAIL;
            }

            ret = mbedtls_ssl_read(&ml->derp.ssl, resp_buf + resp_len, 1);
            if (ret < 0) {
                if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE ||
                    ret == MBEDTLS_ERR_SSL_TIMEOUT) {
                    vTaskDelay(pdMS_TO_TICKS(10));
                    continue;
                }
                ESP_LOGE(TAG, "HTTP upgrade read failed: -0x%04x", -ret);
                if (!derp_failure_stage) derp_trace_failure(ml, ret);
                ml_close_sock(sock);
                ml->derp.sockfd = -1;
                return ESP_FAIL;
            }
            if (ret == 0) {
                ESP_LOGE(TAG, "Connection closed during HTTP upgrade");
                if (!derp_failure_stage) derp_trace_failure(ml, ret);
                ml_close_sock(sock);
                ml->derp.sockfd = -1;
                return ESP_FAIL;
            }
            resp_len++;

            /* Check for \r\n\r\n */
            if (resp_len >= 4 &&
                resp_buf[resp_len - 4] == '\r' && resp_buf[resp_len - 3] == '\n' &&
                resp_buf[resp_len - 2] == '\r' && resp_buf[resp_len - 1] == '\n') {
                found_end = true;
                break;
            }
        }

        resp_buf[resp_len] = '\0';

        derp_failure_stage = 0;
        derp_trace_stage = 8;
        if (!found_end || strstr((char *)resp_buf, "101") == NULL) {
            ESP_LOGE(TAG, "DERP upgrade rejected: %.100s", resp_buf);
            if (!derp_failure_stage) derp_trace_failure(ml, ESP_FAIL);
            ml_close_sock(sock);
            ml->derp.sockfd = -1;
            return ESP_FAIL;
        }
        ESP_LOGI(TAG, "HTTP 101 Switching Protocols received");
    }

    /* Match v1 exactly: O_NONBLOCK + short SO_RCVTIMEO + SO_SNDTIMEO.
     * O_NONBLOCK ensures read()/write() never block indefinitely.
     * SO_RCVTIMEO provides 100ms polling rhythm for reads.
     * SO_SNDTIMEO prevents writes from blocking too long. */
    {
        int flags = ml_fcntl(sock, F_GETFL, 0);
        if (flags >= 0) {
            ml_fcntl(sock, F_SETFL, flags | O_NONBLOCK);
        }
        struct timeval io_tv = { .tv_sec = 0, .tv_usec = 100000 };  /* 100ms */
        ml_setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &io_tv, sizeof(io_tv));
        ml_setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &io_tv, sizeof(io_tv));
    }

    /* ========================================================
     * DERP Handshake: ServerKey -> ClientInfo -> ServerInfo
     * ======================================================== */

    derp_failure_stage = 0;
    derp_trace_stage = 9;
    /* Step 1: Read ServerKey frame header using reliable read helper */
    uint8_t frame_type;
    uint32_t frame_len;
    esp_err_t err = derp_recv_frame_header(ml, &frame_type, &frame_len, DERP_CONNECT_TIMEOUT_MS);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to read ServerKey frame header (err=%d)", err);
        if (!derp_failure_stage) derp_trace_failure(ml, ESP_FAIL);
        ml_close_sock(sock);
        ml->derp.sockfd = -1;
        return ESP_FAIL;
    }

    if (frame_type != DERP_FRAME_SERVER_KEY || frame_len < 40) {
        ESP_LOGE(TAG, "Expected ServerKey frame (0x01), got 0x%02x len=%lu",
                 frame_type, (unsigned long)frame_len);
        if (!derp_failure_stage) derp_trace_failure(ml, ESP_FAIL);
        ml_close_sock(sock);
        ml->derp.sockfd = -1;
        return ESP_FAIL;
    }

    /* Read and verify 8-byte magic */
    uint8_t magic[8];
    static const uint8_t DERP_MAGIC[8] = {0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91};
    if (derp_tls_read_all(ml, magic, 8, DERP_CONNECT_TIMEOUT_MS) < 0) {
        ESP_LOGE(TAG, "Failed to read ServerKey magic");
        if (!derp_failure_stage) derp_trace_failure(ml, ESP_FAIL);
        ml_close_sock(sock);
        ml->derp.sockfd = -1;
        return ESP_FAIL;
    }

    if (memcmp(magic, DERP_MAGIC, 8) != 0) {
        ESP_LOGE(TAG, "Invalid DERP magic: %02x%02x%02x%02x%02x%02x%02x%02x",
                 magic[0], magic[1], magic[2], magic[3],
                 magic[4], magic[5], magic[6], magic[7]);
        if (!derp_failure_stage) derp_trace_failure(ml, ESP_FAIL);
        ml_close_sock(sock);
        ml->derp.sockfd = -1;
        return ESP_FAIL;
    }
    ESP_LOGI(TAG, "DERP magic verified");

    /* Read 32-byte server public key */
    uint8_t derp_server_key[32];
    if (derp_tls_read_all(ml, derp_server_key, 32, DERP_CONNECT_TIMEOUT_MS) < 0) {
        ESP_LOGE(TAG, "Failed to read server key");
        if (!derp_failure_stage) derp_trace_failure(ml, ESP_FAIL);
        ml_close_sock(sock);
        ml->derp.sockfd = -1;
        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "DERP server key received (first 8): %02x%02x%02x%02x%02x%02x%02x%02x",
             derp_server_key[0], derp_server_key[1], derp_server_key[2], derp_server_key[3],
             derp_server_key[4], derp_server_key[5], derp_server_key[6], derp_server_key[7]);

    /* Skip remaining bytes if frame_len > 40 */
    if (frame_len > 40) {
        uint8_t skip_buf[64];
        size_t remaining = frame_len - 40;
        while (remaining > 0) {
            size_t chunk = remaining > sizeof(skip_buf) ? sizeof(skip_buf) : remaining;
            if (derp_tls_read_all(ml, skip_buf, chunk, DERP_CONNECT_TIMEOUT_MS) < 0) break;
            remaining -= chunk;
        }
    }

    derp_failure_stage = 0;
    derp_trace_stage = 10;
    /* Step 2: Send ClientInfo frame (type 0x02)
     * Payload: [our_nodekey(32)][nonce(24)][nacl_box(JSON)] */
    {
        const char *client_info_json = "{\"Version\":2,\"CanAckPings\":true,\"IsProber\":false}";
        size_t json_len = strlen(client_info_json);

        /* Generate random nonce */
        uint8_t nonce[NACL_BOX_NONCEBYTES];
        esp_fill_random(nonce, NACL_BOX_NONCEBYTES);

        /* Encrypt JSON with NaCl box: our WG private key -> DERP server public key */
        size_t ciphertext_len = json_len + NACL_BOX_MACBYTES;
        uint8_t *ciphertext = malloc(ciphertext_len);
        if (!ciphertext) {
            derp_trace_failure(ml, ESP_ERR_NO_MEM);
            ml_close_sock(sock);
            ml->derp.sockfd = -1;
            return ESP_FAIL;
        }

        ret = nacl_box(ciphertext,
                     (const uint8_t *)client_info_json, json_len,
                     nonce,
                     derp_server_key,       /* recipient: DERP server */
                     ml->wg_private_key     /* sender: our WG node key */
                     );
        if (ret != 0) {
            ESP_LOGE(TAG, "NaCl box encrypt failed");
            derp_trace_failure(ml, ret);
            free(ciphertext);
            ml_close_sock(sock);
            ml->derp.sockfd = -1;
            return ESP_FAIL;
        }

        /* Build ClientInfo frame payload: nodekey(32) + nonce(24) + ciphertext */
        size_t ci_payload_len = 32 + NACL_BOX_NONCEBYTES + ciphertext_len;
        uint8_t *ci_payload = malloc(ci_payload_len);
        if (!ci_payload) {
            derp_trace_failure(ml, ESP_ERR_NO_MEM);
            free(ciphertext);
            ml_close_sock(sock);
            ml->derp.sockfd = -1;
            return ESP_FAIL;
        }

        memcpy(ci_payload, ml->wg_public_key, 32);
        memcpy(ci_payload + 32, nonce, NACL_BOX_NONCEBYTES);
        memcpy(ci_payload + 32 + NACL_BOX_NONCEBYTES, ciphertext, ciphertext_len);
        free(ciphertext);

        ESP_LOGI(TAG, "DERP ClientInfo prepared");

        /* Send ClientInfo frame */
        if (derp_write_frame(ml, DERP_FRAME_CLIENT_INFO, ci_payload, ci_payload_len) < 0) {
            ESP_LOGE(TAG, "Failed to send ClientInfo");
            free(ci_payload);
            if (!derp_failure_stage) derp_trace_failure(ml, ESP_FAIL);
            ml_close_sock(sock);
            ml->derp.sockfd = -1;
            return ESP_FAIL;
        }
        free(ci_payload);

        ESP_LOGI(TAG, "ClientInfo sent");
    }

    derp_failure_stage = 0;
    derp_trace_stage = 11;
    /* Step 3: Read ServerInfo frame (type 0x03) */
    {
        uint8_t si_type;
        uint32_t si_len;
        err = derp_recv_frame_header(ml, &si_type, &si_len, DERP_CONNECT_TIMEOUT_MS);
        if (err == ESP_OK && si_type == DERP_FRAME_SERVER_INFO && si_len > 0) {
            /* Read and discard ServerInfo payload */
            uint8_t *si_buf = malloc(si_len);
            if (si_buf) {
                derp_tls_read_all(ml, si_buf, si_len, DERP_CONNECT_TIMEOUT_MS);
                free(si_buf);
            }
            ESP_LOGI(TAG, "ServerInfo received (discarded)");
        } else if (err != ESP_OK) {
            ESP_LOGW(TAG, "No ServerInfo frame (continuing anyway)");
        }
    }

    derp_failure_stage = 0;
    derp_trace_stage = 12;
    /* Send NotePreferred (type 0x07): this is our preferred DERP */
    {
        uint8_t preferred = 0x01;
        if (derp_write_frame(ml, DERP_FRAME_NOTE_PREFERRED, &preferred, 1) < 0)
                wireguardif_rx_count(WG_RX_DERP_IGNORED_TX_FAIL);
    }

    /* Switch socket to short timeout for data phase.
     * Long timeout was needed for TLS handshake, but polling must be fast. */
    {
        struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };  /* 200ms */
        ml_setsockopt(ml->derp.sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        mbedtls_ssl_conf_read_timeout(&ml->derp.ssl_conf, 200);
    }

    if (!derp_coord_ready(ml)) { derp_trace_failure(ml, ESP_ERR_INVALID_STATE); return ESP_ERR_INVALID_STATE; }
    ml->derp.connected_region = actual_region;
    ml->derp.connected = true;
    ml->derp.last_recv_ms = ml_get_time_ms();
    xEventGroupSetBits(ml->events, ML_EVT_DERP_CONNECTED);

    int64_t t_derp_done = esp_timer_get_time();
    ESP_LOGI(TAG, "[TIMING] DERP total: %lld ms (DNS=%lld, TCP=%lld, TLS=%lld, proto=%lld)",
             (t_derp_done - t_derp_start) / 1000,
             (t_derp_dns - t_derp_start) / 1000,
             (t_derp_tcp - t_derp_dns) / 1000,
             (t_derp_tls - t_derp_tcp) / 1000,
             (t_derp_done - t_derp_tls) / 1000);
    ESP_LOGI(TAG, "DERP handshake complete, connected");
    wireguardif_derp_note(3, 12, 0, 0, actual_region, ml->derp.sockfd);
    return ESP_OK;
}

void ml_derp_disconnect(microlink_t *ml) {
    ml->derp.rx_header_have = 0;
    ml->derp.rx_header_first_us = 0;
    memset(ml->derp.rx_header, 0, sizeof(ml->derp.rx_header));
    ml->derp.connected = false;
    ml->derp.connected_region = 0;
    xEventGroupClearBits(ml->events, ML_EVT_DERP_CONNECTED);

    if (ml->derp.sockfd >= 0) {
        mbedtls_ssl_close_notify(&ml->derp.ssl);
        ml_close_sock(ml->derp.sockfd);
        ml->derp.sockfd = -1;
    }

    /* Failed handshakes may already have closed the socket. Always free TLS. */
    mbedtls_ssl_free(&ml->derp.ssl);
    mbedtls_ssl_config_free(&ml->derp.ssl_conf);

    /* Drain TX queue */
    ml_derp_tx_item_t item;
    while (xQueueReceive(ml->derp_tx_queue, &item, 0) == pdTRUE) {
        if (item.frame_type == DERP_FRAME_SEND_PACKET)
            wireguardif_tx_packet_note(5, item.data, item.len, 3);
        free(item.data);
    }

    ESP_LOGI(TAG, "DERP disconnected");
}

/* Rotate within the selected region after failures; never disable TLS to fail over. */
esp_err_t ml_derp_connect(microlink_t *ml) {
    if (!derp_coord_ready(ml)) return ESP_ERR_INVALID_STATE;
    ml->derp.rx_header_have = 0;
    ml->derp.rx_header_first_us = 0;
    memset(ml->derp.rx_header, 0, sizeof(ml->derp.rx_header));
    esp_err_t result = derp_connect_once(ml);
    if (result != ESP_OK) {
        ml_derp_disconnect(ml);
        ++ml->derp_node_cursor;
    } else ml->derp_node_cursor = 0;
    return result;
}
