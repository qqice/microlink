/* Boot-cumulative numeric-only observations. No reset or packet retention.
 * Relaxed 32-bit atomics: snapshot fields are independent, not transactional;
 * increments wrap modulo 2^32. No locks, timers, or network operations. */
#ifndef WIREGUARDIF_RX_STATS_H
#define WIREGUARDIF_RX_STATS_H
#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#if defined(__GNUC__) || defined(__clang__)
#define WG_RX_INLINE static inline __attribute__((unused))
#else
#define WG_RX_INLINE static inline
#endif
#ifdef __cplusplus
extern "C" {
#endif
typedef struct {
    uint32_t derp_frame;
    uint32_t derp_enqueue;
    uint32_t derp_drop;
    uint32_t wg_dequeue;
    uint32_t wg_unavailable;
    uint32_t pbuf_fail;
    uint32_t receiver_index_miss;
    uint32_t key_reject;
    uint32_t inner_pbuf_fail;
    uint32_t decrypt_fail;
    uint32_t replay_drop;
    uint32_t inner_reject;
    uint32_t inner_ok;
    uint32_t input_ok;
    uint32_t input_error;
    uint32_t tcp_synack;
    uint32_t owner_dispatch_drop;
    uint32_t owner_processed;
    uint32_t transport_rx;
    uint32_t invalid_packet;
    uint32_t empty_keepalive;
    uint32_t header_short_read;
    uint32_t header_resumed;
    uint32_t header_timeout;
    uint32_t derp_read_eof;
    uint32_t derp_tx_want;
    uint32_t derp_tx_retry_exhausted;
    uint32_t derp_tx_zero;
    uint32_t derp_tx_fatal;
    uint32_t derp_upgrade_short_error;
    uint32_t derp_tx_last_stage;
    uint32_t derp_tx_last_ret;
    uint32_t derp_tx_last_ms;
    uint32_t derp_ignored_tx_fail;
    uint32_t ctrl_noise_start;
    uint32_t ctrl_noise_fail;
    uint32_t ctrl_h2_ping_fail;
    uint32_t ctrl_map_poll_fail;
    uint32_t ctrl_watchdog;
    uint32_t ctrl_reconnect;
    uint32_t ctrl_reconnect_ms;
    uint32_t ctrl_last_reason;
    uint32_t ctrl_last_ret;
    uint32_t ctrl_last_ms;
    uint32_t ctrl_rx_idle;
    uint32_t ctrl_rx_partial_timeout;
    uint32_t ctrl_rx_eof;
    uint32_t ctrl_rx_invalid;
    uint32_t ctrl_rx_auth_fail;
    uint32_t ctrl_upgrade_fragmented;
    uint32_t derp_sock_rx_calls;
    uint32_t derp_sock_rx_positive_count;
    uint32_t derp_sock_rx_bytes;
    uint32_t derp_sock_rx_timeout;
    uint32_t derp_sock_rx_eof;
    uint32_t derp_sock_rx_reset;
    uint32_t derp_sock_rx_fatal_other;
    uint32_t derp_sock_rx_last_ret;
    uint32_t derp_sock_rx_last_ms;
    uint32_t ctrl_sock_rx_calls;
    uint32_t ctrl_sock_rx_positive_count;
    uint32_t ctrl_sock_rx_bytes;
    uint32_t ctrl_sock_rx_timeout;
    uint32_t ctrl_sock_rx_eof;
    uint32_t ctrl_sock_rx_reset;
    uint32_t ctrl_sock_rx_fatal_other;
    uint32_t ctrl_sock_rx_last_ret;
    uint32_t ctrl_sock_rx_last_ms;
} wireguardif_rx_stats_t;
enum {
    WG_RX_DERP_FRAME,
    WG_RX_DERP_ENQUEUE,
    WG_RX_DERP_DROP,
    WG_RX_WG_DEQUEUE,
    WG_RX_WG_UNAVAILABLE,
    WG_RX_PBUF_FAIL,
    WG_RX_RECEIVER_INDEX_MISS,
    WG_RX_KEY_REJECT,
    WG_RX_INNER_PBUF_FAIL,
    WG_RX_DECRYPT_FAIL,
    WG_RX_REPLAY_DROP,
    WG_RX_INNER_REJECT,
    WG_RX_INNER_OK,
    WG_RX_INPUT_OK,
    WG_RX_INPUT_ERROR,
    WG_RX_TCP_SYNACK,
    WG_RX_OWNER_DISPATCH_DROP,
    WG_RX_OWNER_PROCESSED,
    WG_RX_TRANSPORT_RX,
    WG_RX_INVALID_PACKET,
    WG_RX_EMPTY_KEEPALIVE,
    WG_RX_HEADER_SHORT_READ,
    WG_RX_HEADER_RESUMED,
    WG_RX_HEADER_TIMEOUT,
    WG_RX_DERP_READ_EOF,
    WG_RX_DERP_TX_WANT,
    WG_RX_DERP_TX_RETRY_EXHAUSTED,
    WG_RX_DERP_TX_ZERO,
    WG_RX_DERP_TX_FATAL,
    WG_RX_DERP_UPGRADE_SHORT_ERROR,
    WG_RX_DERP_TX_LAST_STAGE,
    WG_RX_DERP_TX_LAST_RET,
    WG_RX_DERP_TX_LAST_MS,
    WG_RX_DERP_IGNORED_TX_FAIL,
    WG_RX_CTRL_NOISE_START,
    WG_RX_CTRL_NOISE_FAIL,
    WG_RX_CTRL_H2_PING_FAIL,
    WG_RX_CTRL_MAP_POLL_FAIL,
    WG_RX_CTRL_WATCHDOG,
    WG_RX_CTRL_RECONNECT,
    WG_RX_CTRL_RECONNECT_MS,
    WG_RX_CTRL_LAST_REASON,
    WG_RX_CTRL_LAST_RET,
    WG_RX_CTRL_LAST_MS,
    WG_RX_CTRL_RX_IDLE,
    WG_RX_CTRL_RX_PARTIAL_TIMEOUT,
    WG_RX_CTRL_RX_EOF,
    WG_RX_CTRL_RX_INVALID,
    WG_RX_CTRL_RX_AUTH_FAIL,
    WG_RX_CTRL_UPGRADE_FRAGMENTED,
    WG_RX_DERP_SOCK_RX_CALLS,
    WG_RX_DERP_SOCK_RX_POSITIVE_COUNT,
    WG_RX_DERP_SOCK_RX_BYTES,
    WG_RX_DERP_SOCK_RX_TIMEOUT,
    WG_RX_DERP_SOCK_RX_EOF,
    WG_RX_DERP_SOCK_RX_RESET,
    WG_RX_DERP_SOCK_RX_FATAL_OTHER,
    WG_RX_DERP_SOCK_RX_LAST_RET,
    WG_RX_DERP_SOCK_RX_LAST_MS,
    WG_RX_CTRL_SOCK_RX_CALLS,
    WG_RX_CTRL_SOCK_RX_POSITIVE_COUNT,
    WG_RX_CTRL_SOCK_RX_BYTES,
    WG_RX_CTRL_SOCK_RX_TIMEOUT,
    WG_RX_CTRL_SOCK_RX_EOF,
    WG_RX_CTRL_SOCK_RX_RESET,
    WG_RX_CTRL_SOCK_RX_FATAL_OTHER,
    WG_RX_CTRL_SOCK_RX_LAST_RET,
    WG_RX_CTRL_SOCK_RX_LAST_MS,
    WG_RX_COUNT
};
extern uint32_t wireguardif_rx_counters[WG_RX_COUNT];
WG_RX_INLINE void wireguardif_rx_count(unsigned field) {
    __atomic_fetch_add(&wireguardif_rx_counters[field], 1U, __ATOMIC_RELAXED);
}
/* Numeric only, independent relaxed observations; zero is not a health claim.
 * ret is signed int modulo 2^32; ms wraps modulo 2^32. */
enum { WG_DERP_TX_NONE=0, WG_DERP_TX_HEADER=1, WG_DERP_TX_BODY=2, WG_DERP_TX_HTTP_UPGRADE=3 };
enum { WG_CTRL_NONE=0, WG_CTRL_NOISE_START=1, WG_CTRL_NOISE_FAIL=2,
       WG_CTRL_H2_PING_FAIL=3, WG_CTRL_MAP_POLL_FAIL=4, WG_CTRL_WATCHDOG=5, WG_CTRL_RECONNECT=6 };
WG_RX_INLINE void wireguardif_rx_store(unsigned field, uint32_t value) {
    __atomic_store_n(&wireguardif_rx_counters[field], value, __ATOMIC_RELAXED);
}
/* External TCP receive boundary only: DERP TLS ciphertext / Ctrl raw Noise.
 * Not decrypted WG/IP bytes. Default-on, no payload/address/socket retention.
 * Each role has seven modulo counters and two independent metadata stores.
 * Negative return values use uint32 two's-complement encoding. Classification
 * consults saved_errno only when ret < 0 (successful reads may leave it stale).
 * Caller restores saved_errno after time acquisition and this observer. */
enum { WG_RX_SOCKET_DERP_TLS = 0, WG_RX_SOCKET_CTRL_RAW = 1 };
WG_RX_INLINE void wireguardif_rx_socket_note(unsigned role, int ret,
                                             int saved_errno, uint32_t ms) {
    unsigned base = role == WG_RX_SOCKET_DERP_TLS ? WG_RX_DERP_SOCK_RX_CALLS :
                                                  WG_RX_CTRL_SOCK_RX_CALLS;
    wireguardif_rx_count(base);
    if (ret > 0) {
        wireguardif_rx_count(base + 1);
        __atomic_fetch_add(&wireguardif_rx_counters[base + 2], (uint32_t)ret, __ATOMIC_RELAXED);
    } else if (ret == 0) {
        wireguardif_rx_count(base + 4);
    } else if (saved_errno == EAGAIN || saved_errno == EWOULDBLOCK) {
        wireguardif_rx_count(base + 3);
    } else if (saved_errno == ECONNRESET || saved_errno == EPIPE) {
        wireguardif_rx_count(base + 5);
    } else {
        wireguardif_rx_count(base + 6);
    }
    wireguardif_rx_store(base + 7, (uint32_t)ret);
    wireguardif_rx_store(base + 8, ms);
}
/* Numeric-only lifecycle. SSL errno is only a hint; stage 19 is raw BIO.
 * Callback must not reenter DERP. No payload/key/address/certificate reads. */
extern void mosaico_derp_trace(uint32_t kind, uint32_t stage, int32_t ret,
    int32_t errno_hint, uint32_t region, int32_t fd) __attribute__((weak));
WG_RX_INLINE void wireguardif_derp_note(uint32_t kind, uint32_t stage,
    int32_t ret, int32_t errno_hint, uint32_t region, int32_t fd) {
    int saved_errno = errno;
    if (mosaico_derp_trace)
        mosaico_derp_trace(kind, stage, ret, errno_hint, region, fd);
    errno = saved_errno;
}
/* Optional, numeric-only TX observer. No queue fields or packet retention.
 * Stage 6 preserves derp_write_frame's convention: 0 is full-frame success. */
extern void mosaico_wg_tx_trace(uint32_t stage, uint32_t receiver,
    uint32_t counter_lo, uint32_t counter_hi, uint32_t src_port,
    uint32_t dst_port, uint32_t seq, int32_t result) __attribute__((weak));
WG_RX_INLINE void wireguardif_tx_note(uint32_t stage, uint32_t receiver,
    uint32_t counter_lo, uint32_t counter_hi, uint32_t src_port,
    uint32_t dst_port, uint32_t seq, int32_t result) {
    if (mosaico_wg_tx_trace) {
        int saved_errno = errno;
        mosaico_wg_tx_trace(stage, receiver, counter_lo, counter_hi,
                            src_port, dst_port, seq, result);
        errno = saved_errno;
    }
}
WG_RX_INLINE uint32_t wireguardif_tx_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
/* Only the 16-byte public WG4 header is read; DISCO/handshakes ignored. */
WG_RX_INLINE void wireguardif_tx_packet_note(uint32_t stage,
    const uint8_t *data, size_t len, int32_t result) {
    if (!mosaico_wg_tx_trace || !data || len < 16 ||
        wireguardif_tx_le32(data) != 4) return;
    wireguardif_tx_note(stage, wireguardif_tx_le32(data + 4),
        wireguardif_tx_le32(data + 8), wireguardif_tx_le32(data + 12),
        0, 0, 0, result);
}
wireguardif_rx_stats_t wireguardif_rx_stats(void);
/* IPv4 only (current quota transport), excludes fragments and truncated TCP.
 * Read bytes only after authenticated/replay/allowed-source/length gates. */
WG_RX_INLINE int wireguardif_rx_is_synack(const void *payload, size_t length) {
    const uint8_t *ip = (const uint8_t *)payload;
    if (!ip || length < 20 || (ip[0] >> 4) != 4 || ip[9] != 6) return 0;
    size_t ihl = (ip[0] & 15U) * 4U;
    size_t total = ((size_t)ip[2] << 8) | ip[3];
    if (ihl < 20 || total > length || total < ihl + 20 ||
        (ip[6] & 0x3FU) || ip[7]) return 0;
    const uint8_t *tcp = ip + ihl;
    size_t thl = (tcp[12] >> 4) * 4U;
    return thl >= 20 && thl <= total - ihl && (tcp[13] & 0x12U) == 0x12U;
}
#undef WG_RX_INLINE
#ifdef __cplusplus
}
#endif
#endif
