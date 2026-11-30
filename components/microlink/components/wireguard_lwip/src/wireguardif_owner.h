/* Synchronous, re-entrant owner dispatch for ESP-IDF lwIP.
 * Never call with a mutex needed by TCPIP callbacks. The callback must not
 * use BSD sockets or wait for work on TCPIP. With core locking off, crypto
 * executes on TCPIP; with it on, the caller executes while holding the core.
 */
#ifndef WIREGUARDIF_OWNER_H
#define WIREGUARDIF_OWNER_H
#include <stdbool.h>
#include "lwip/tcpip.h"
#include "lwip/sys.h"
static inline bool wireguardif_owner_current(void) {
    return sys_thread_tcpip(LWIP_CORE_LOCK_QUERY_HOLDER);
}
static inline err_t wireguardif_owner_call(tcpip_callback_fn fn, void *ctx) {
    if (wireguardif_owner_current()) {
        fn(ctx);
        return ERR_OK;
    }
    return tcpip_callback_wait(fn, ctx);
}
#endif
