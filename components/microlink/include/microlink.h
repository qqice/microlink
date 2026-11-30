/**
 * @file microlink.h
 * @brief MicroLink v2 - ESP32 Tailscale Client (Public API)
 *
 * Production-ready Tailscale client for ESP32-S3 with:
 * - Queue-based architecture (no mutex deadlocks)
 * - Dedicated tasks for DERP TX, network I/O, coordination, WireGuard
 * - Rate-limited DISCO (matching native tailscaled timing)
 * - Async STUN (non-blocking)
 * - PSRAM-optimized memory layout
 */

#pragma once

#include "esp_err.h"
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque handle */
typedef struct microlink_s microlink_t;

/* Always-on version 1 RAM metadata; no keys/payloads. Drop-new retains earliest
 * 16 events. Fixed store allocated once by DERP owner; S31 uses PSRAM only.
 * Allocation failure never blocks dialing (capacity=0, allocation_failures=1).
 * Counters wrap modulo 2^32; getters never reset. Only consume the
 * matching head seq. family=4/6/0; node_index=UINT16_MAX means built-in fallback.
 * address is network-order bytes (IPv4 first 4); candidate is the actual lookup
 * host, NUL terminated, candidate_len is stored bytes (max 127).
 * Lookup errno is valid only for EAI_SYSTEM. BEGIN has no API result yet. */
#define MICROLINK_DERP_CANDIDATE_VERSION 1u
#define MICROLINK_DERP_CANDIDATE_CAPACITY 16u
enum { MICROLINK_DERP_SOURCE_MAP_V4 = 1, MICROLINK_DERP_SOURCE_MAP_V6 = 2,
       MICROLINK_DERP_SOURCE_HOSTNAME = 3 };
enum { MICROLINK_DERP_LOOKUP_RESULT = 1, MICROLINK_DERP_SOCKET_RESULT = 2,
       MICROLINK_DERP_CONNECT_BEGIN = 3, MICROLINK_DERP_CONNECT_RESULT = 4 };
typedef struct {
    uint32_t version, seq, attempt_id;
    uint64_t monotonic_ms;
    uint32_t elapsed_ms;
    int32_t result, error;
    uint16_t region, port, node_index;
    uint8_t family, source, stage;
    bool errno_valid;
    uint8_t address[16];
    uint16_t candidate_len;
    bool candidate_truncated;
    char candidate[128];
} microlink_derp_candidate_t;
typedef struct {
    uint32_t version, capacity, pending, produced, dropped, attempts, allocation_failures;
} microlink_derp_candidate_stats_t;
bool microlink_derp_candidate_peek(microlink_derp_candidate_t *out);
bool microlink_derp_candidate_consume(uint32_t seq);
bool microlink_derp_candidate_get_last_failure(microlink_derp_candidate_t *out);
void microlink_derp_candidate_get_stats(microlink_derp_candidate_stats_t *out);

/* Cached device-wide DERP stack metadata only; no keys or packet contents.
 * selected_pool: 0=not created/failed, 1=RTC, 2=INTERNAL fallback.
 * marker_* describe one actual running task-local address, not live heap stats.
 * Counters are cumulative since boot; selection/marker describe last create. */
typedef struct {
    uint32_t version;
    uint32_t requested_stack_bytes;
    uint32_t selected_pool;
    uintptr_t marker_address;
    uint32_t marker_rtc;
    uint32_t marker_internal;
    uint32_t marker_dma;
    uint32_t create_failures;
    uint32_t external_joins;
} microlink_derp_stack_diag_t;
void microlink_derp_stack_get_diagnostics(microlink_derp_stack_diag_t *out);

/**
 * Run a deterministic ChaCha20-Poly1305 known-answer and tamper-rejection test.
 * This performs no network or account operation.
 */
esp_err_t ml_noise_selftest(void);

/* Numeric, device-wide cumulative boot counters. Getter copies cached metadata
 * only: no WG/peer reads, owner dispatch, clock, socket, keys or reset. */
typedef struct {
    uint32_t version;
    uint32_t probe_stale;
    uint32_t foreign_sender;
    uint32_t probe_cancelled;
    uint32_t pending_deferred;
    uint32_t endpoint_promoted;
    uint32_t oneshot_requested;
    uint32_t key_mismatch;
    uint32_t invalid_state;
    uint32_t connect_error;
    uint32_t owner_error;
} microlink_peer_path_diag_t;
void microlink_peer_path_get_diagnostics(microlink_peer_path_diag_t *out);

/* First coordinator task/attempt only, retained across radio resumes.
 * Absolute MCU uptime ms (esp_timer/1000, uint32 wrap), version=1.
 * valid_mask bit N distinguishes reached mark N (including 0ms) from missing.
 * Marks: 0 task begin; 1 STUN DNS/probe dispatch; 2 TCP; 3 Noise+proactive;
 * 4 H2 preface; 5 Register; 6 Map fetch/parse; 7 DERP conditional wait;
 * 8 long-poll+endpoint publish attempted; 9 CONNECTED state published.
 * Failure/disconnect/cleanup freezes the partial first-attempt snapshot.
 * Getter copies cached metadata only, is NULL-safe, and never resets it. */
typedef struct {
    uint32_t version;
    uint32_t valid_mask;
    uint32_t mark_ms[10];
} microlink_startup_timing_t;
void microlink_startup_timing_get(microlink_startup_timing_t *out);

/* Configuration */
typedef struct {
    const char *auth_key;       /* Tailscale auth key (tskey-auth-...) */
    const char *device_name;    /* Device hostname on the tailnet */
    bool enable_derp;           /* Enable DERP relay (default: true) */
    bool enable_stun;           /* Enable STUN endpoint discovery */
    bool enable_disco;          /* Enable DISCO NAT traversal */
    uint8_t max_peers;          /* Max simultaneous peers (default: 16) */
    int8_t wifi_tx_power_dbm;   /* WiFi TX power in dBm (0 = default 19.5) */

    /* Priority peer: guaranteed a WG slot even when peer table is full.
     * On large tailnets the NVS cache can fill the peer table at boot
     * before the priority peer arrives from MapResponse. When the table
     * is full and a peer matching this IP arrives, the least-recently-used
     * non-priority peer is evicted to make room.
     * Set to 0 to disable (all peers treated equally). */
    uint32_t priority_peer_ip;  /* VPN IP in host byte order (e.g., microlink_parse_ip("100.x.y.z")) */

    /* Optional timing overrides (0 = use defaults) */
    uint32_t disco_heartbeat_ms;    /* DISCO keepalive interval (default: 3000) */
    uint32_t stun_interval_ms;      /* STUN re-probe interval (default: 23000) */
    uint32_t ctrl_watchdog_ms;      /* Control plane watchdog timeout (default: 120000) */
} microlink_config_t;

/* Peer info (read-only snapshot) */
typedef struct {
    uint32_t vpn_ip;
    char hostname[64];
    uint8_t public_key[32];
    bool online;
    bool direct_path;           /* true if communicating via direct UDP */
} microlink_peer_info_t;

/* Connection state */
typedef enum {
    ML_STATE_IDLE = 0,
    ML_STATE_WIFI_WAIT,
    ML_STATE_CONNECTING,
    ML_STATE_REGISTERING,
    ML_STATE_CONNECTED,
    ML_STATE_RECONNECTING,
    ML_STATE_ERROR,
} microlink_state_t;

/* Callback types */
typedef void (*microlink_state_cb_t)(microlink_t *ml, microlink_state_t state, void *user_data);
typedef void (*microlink_peer_cb_t)(microlink_t *ml, const microlink_peer_info_t *peer, void *user_data);
typedef void (*microlink_data_cb_t)(microlink_t *ml, uint32_t src_ip, const uint8_t *data,
                                     size_t len, void *user_data);

/**
 * @brief Factory reset — erase all stored keys and cached peers
 * @return ESP_OK on success
 *
 * Must be called BEFORE microlink_init(). Erases:
 * - Machine key, WireGuard key, DISCO key (NVS namespace "microlink")
 * - Cached peer data (NVS namespace "ml_peers")
 * After reset, next microlink_init() will generate fresh keys.
 */
esp_err_t microlink_factory_reset(void);

/**
 * @brief Initialize MicroLink
 * @param config Configuration (copied internally)
 * @return Handle on success, NULL on failure
 *
 * Creates all internal tasks, queues, and event groups.
 * Does NOT start connecting - call microlink_start() for that.
 */
microlink_t *microlink_init(const microlink_config_t *config);

/**
 * @brief Start connecting to Tailscale
 * @param ml Handle from microlink_init()
 * @return ESP_OK on success
 *
 * WiFi must be connected before calling this.
 * Connection proceeds asynchronously - use callbacks or poll state.
 */
esp_err_t microlink_start(microlink_t *ml);

/**
 * @brief Rebind to a new network interface without destroying the session
 * @param ml Handle
 * @return ESP_OK on success
 *
 * Use this when switching between WiFi and cellular (or vice versa).
 * Closes and reopens all sockets on the new interface while preserving:
 * - WireGuard peer state and crypto keys
 * - Peer table and DISCO discovery state
 * - VPN IP assignment
 * - Task state machines
 *
 * The coord and DERP connections will reconnect automatically (~5-10s).
 * Much faster than stop/destroy/init/start which requires full re-registration
 * and MapResponse re-download.
 */
esp_err_t microlink_rebind(microlink_t *ml);

/**
 * @brief Stop and disconnect from Tailscale
 * @param ml Handle
 * @return ESP_OK on success
 *
 * Gracefully shuts down all tasks and closes connections.
 */
esp_err_t microlink_stop(microlink_t *ml);

/**
 * @brief Destroy MicroLink instance and free all resources
 * @param ml Handle (NULL-safe)
 */
void microlink_destroy(microlink_t *ml);

/**
 * @brief Get current connection state
 */
microlink_state_t microlink_get_state(const microlink_t *ml);

/**
 * @brief Check if connected and ready to send/receive
 */
bool microlink_is_connected(const microlink_t *ml);

/**
 * @brief Get our assigned VPN IP
 * @return VPN IP in host byte order, 0 if not yet assigned
 */
uint32_t microlink_get_vpn_ip(const microlink_t *ml);

/**
 * @brief Get number of known peers
 */
int microlink_get_peer_count(const microlink_t *ml);

/**
 * @brief Get peer info by index
 * @param ml Handle
 * @param index Peer index (0 to peer_count-1)
 * @param info Output peer info (copied)
 * @return ESP_OK if valid index
 */
esp_err_t microlink_get_peer_info(const microlink_t *ml, int index, microlink_peer_info_t *info);

/**
 * @brief Send UDP data to a peer by VPN IP
 * @param ml Handle
 * @param dest_vpn_ip Destination VPN IP (host byte order)
 * @param data Payload
 * @param len Payload length (max 1400 bytes)
 * @return ESP_OK on success, ESP_ERR_TIMEOUT if send queue full
 */
esp_err_t microlink_send(microlink_t *ml, uint32_t dest_vpn_ip,
                          const uint8_t *data, size_t len);

/**
 * @brief Register callbacks
 */
/* RAM-only diagnostic selector: 500 (default) or 5000 ms. Not a deadline:
 * positive progress resets retries, header/body have independent counts.
 * Atomic setter applies next frame; invalid/null fails, null getter gives 500. */
esp_err_t microlink_set_derp_tx_retry_budget_ms(microlink_t *ml, uint32_t budget_ms);
uint32_t microlink_get_derp_tx_retry_budget_ms(const microlink_t *ml);
void microlink_set_state_callback(microlink_t *ml, microlink_state_cb_t cb, void *user_data);
void microlink_set_peer_callback(microlink_t *ml, microlink_peer_cb_t cb, void *user_data);
void microlink_set_data_callback(microlink_t *ml, microlink_data_cb_t cb, void *user_data);

/**
 * @brief Convert VPN IP to string
 */
void microlink_ip_to_str(uint32_t ip, char *buf);

/**
 * @brief Parse IP string "A.B.C.D" to host byte order uint32
 * @return IP in host byte order, 0 on error
 */
uint32_t microlink_parse_ip(const char *ip_str);

/**
 * @brief Get default device name based on MAC address
 * @return Static string like "esp32-a1b2c3"
 */
const char *microlink_default_device_name(void);

/**
 * @brief Get device name based on IMEI (cellular modem)
 * @return Static string like "prefix-123456789012345", or NULL if no IMEI available
 *
 * Requires ml_cellular_init() to have been called first.
 * Returns NULL if cellular module is not initialized or IMEI not available.
 */
const char *microlink_imei_device_name(void);

/* ============================================================================
 * MagicDNS — Resolve Tailnet hostnames to VPN IPs
 *
 * Resolves short or FQDN hostnames (e.g., "npc1", "npc1.tail12345.ts.net")
 * against the known peer list. No network calls — lookup only.
 * ========================================================================== */

/**
 * @brief Resolve a tailnet hostname to its VPN IP
 * @param ml Handle
 * @param hostname Short name ("npc1") or FQDN ("npc1.tail12345.ts.net")
 * @return VPN IP in host byte order, 0 if not found
 *
 * Matching rules (in order):
 * 1. Exact match against full peer hostname
 * 2. Prefix match: "npc1" matches "npc1.tail12345.ts.net"
 * 3. Case-insensitive on all matches
 */
uint32_t microlink_resolve(const microlink_t *ml, const char *hostname);

/* ============================================================================
 * UDP Socket API
 *
 * Provides simple UDP send/receive over the Tailscale VPN tunnel.
 * Packets are routed through WireGuard for encryption.
 * ========================================================================== */

/* Opaque UDP socket handle */
typedef struct microlink_udp_socket microlink_udp_socket_t;

/* UDP receive callback (called from RX task context) */
typedef void (*microlink_udp_rx_cb_t)(microlink_udp_socket_t *sock,
                                       uint32_t src_ip, uint16_t src_port,
                                       const uint8_t *data, size_t len,
                                       void *user_data);

/**
 * @brief Create a UDP socket bound to the WireGuard VPN IP
 * @param ml Handle
 * @param local_port Port to bind (0 = auto-assign)
 * @return Socket handle, NULL on failure
 *
 * On creation, sends CallMeMaybe to all peers to trigger WG handshakes.
 */
microlink_udp_socket_t *microlink_udp_create(microlink_t *ml, uint16_t local_port);

/**
 * @brief Close UDP socket and free resources
 */
void microlink_udp_close(microlink_udp_socket_t *sock);

/**
 * @brief Send UDP data to a peer
 * @param sock Socket handle
 * @param dest_ip Destination VPN IP (host byte order)
 * @param dest_port Destination port
 * @param data Payload
 * @param len Payload length (max 1400)
 * @return ESP_OK on success
 */
esp_err_t microlink_udp_send(microlink_udp_socket_t *sock, uint32_t dest_ip,
                              uint16_t dest_port, const void *data, size_t len);

/**
 * @brief Receive UDP data (blocking with timeout)
 * @param sock Socket handle
 * @param src_ip Output source VPN IP (can be NULL)
 * @param src_port Output source port (can be NULL)
 * @param buffer Output buffer
 * @param len In: buffer size, Out: bytes received
 * @param timeout_ms Timeout in milliseconds (0 = non-blocking)
 * @return ESP_OK on success, ESP_ERR_TIMEOUT if timed out
 */
esp_err_t microlink_udp_recv(microlink_udp_socket_t *sock, uint32_t *src_ip,
                              uint16_t *src_port, void *buffer, size_t *len,
                              uint32_t timeout_ms);

/**
 * @brief Register receive callback for immediate packet handling
 * @param sock Socket handle
 * @param cb Callback (NULL to clear)
 * @param user_data Passed to callback
 */
esp_err_t microlink_udp_set_rx_callback(microlink_udp_socket_t *sock,
                                         microlink_udp_rx_cb_t cb, void *user_data);

/**
 * @brief Get local bound port
 */
uint16_t microlink_udp_get_local_port(const microlink_udp_socket_t *sock);

/* ============================================================================
 * TCP Socket API
 *
 * Provides TCP connections over the Tailscale VPN tunnel.
 * Traffic is routed through WireGuard — standard BSD TCP sockets
 * over the encrypted tunnel. Works with any TCP service on a peer
 * (HTTP, Traccar, MQTT, custom protocols, etc).
 * ========================================================================== */

/* Opaque TCP socket handle */
typedef struct microlink_tcp_socket microlink_tcp_socket_t;

/* Numeric-only last completed connect, device-wide. Stages describe the final
 * boundary; first/retry_error distinguish failed TCP attempts from WG wait. */
typedef enum {
    ML_TCP_CONNECT_NONE = 0, ML_TCP_CONNECT_INPUT = 1, ML_TCP_CONNECT_WG_WAIT = 2,
    ML_TCP_CONNECT_SOCKET = 3, ML_TCP_CONNECT_BIND = 4, ML_TCP_CONNECT_FIRST = 5,
    ML_TCP_CONNECT_RETRY_WAIT = 6, ML_TCP_CONNECT_RETRY = 7,
    ML_TCP_CONNECT_ALLOCATION = 8, ML_TCP_CONNECT_SUCCESS = 9
} microlink_tcp_connect_stage_t;
typedef struct {
    uint32_t request_id, peer_ip, wg_wait_ms, elapsed_ms;
    int32_t error, first_error, retry_error;
    int16_t wg_index;
    uint16_t peer_port, endpoint_port;
    uint8_t stage, wg_ready_before, wg_ready_after, netif_index;
    /* Optional peer fields are currently unknown: validity remains zero.
     * Do not inspect WG-task peer maps under the unrelated TCPIP owner. */
    uint8_t peer_snapshot_valid, keypair_valid, endpoint_derp, peer_key_match;
    uint8_t peer_key_match_valid;
} microlink_tcp_connect_diag_t;
/* Copies a small fixed RAM snapshot only. NULL is a no-op. No network IO. */
void microlink_tcp_get_last_connect(microlink_tcp_connect_diag_t *out);


/**
 * @brief Connect TCP to a peer over the VPN tunnel
 * @param ml Handle
 * @param dest_ip Destination VPN IP (host byte order)
 * @param dest_port Destination port
 * @param timeout_ms Shared explicit wait/connect budget in ms (0 = 15s).
 * @return Socket handle, NULL on failure
 *
 * Automatically triggers WG handshake if tunnel is not yet established.
 * Retries once if the initial connect fails due to tunnel not ready.
 * WG polling, retry backoff and nonblocking connect/select share one monotonic
 * deadline. Synchronous WG/core-owner calls and scheduler latency cannot be
 * preempted by this application-level budget.
 */
microlink_tcp_socket_t *microlink_tcp_connect(microlink_t *ml, uint32_t dest_ip,
                                                uint16_t dest_port,
                                                uint32_t timeout_ms);

/**
 * @brief Send data over TCP connection
 * @param sock Socket handle
 * @param data Payload
 * @param len Payload length
 * @return ESP_OK on success, ESP_FAIL on error
 *
 * Blocks until all data is sent or an error occurs.
 */
esp_err_t microlink_tcp_send(microlink_tcp_socket_t *sock, const void *data, size_t len);

/**
 * @brief Receive data from TCP connection
 * @param sock Socket handle
 * @param buffer Output buffer
 * @param len Buffer size
 * @param timeout_ms Timeout in ms (0 = use socket default)
 * @return Bytes received (>0), 0 on timeout, -1 on error/disconnect
 */
int microlink_tcp_recv(microlink_tcp_socket_t *sock, void *buffer, size_t len,
                        uint32_t timeout_ms);

/**
 * @brief Check if TCP connection is still alive
 */
bool microlink_tcp_is_connected(const microlink_tcp_socket_t *sock);

/**
 * @brief Close TCP connection and free resources
 */
void microlink_tcp_close(microlink_tcp_socket_t *sock);

#ifdef __cplusplus
}
#endif
