/* Bounded observational probes: each call site samples twice per boot.
 * Address API checks the containing heap, not just the individual allocation.
 * No key, packet bytes, abort, or repair. Counters are used only in WG owner.
 */
#ifndef WIREGUARDIF_DIAG_H
#define WIREGUARDIF_DIAG_H
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
static inline void wireguardif_diag(const char *stage, const void *addr, unsigned *budget) {
    if (*budget >= 2) return;
    ++*budget;
    bool ok = addr && heap_caps_check_integrity_addr((intptr_t)addr, false);
    ESP_LOGI("wg_heap_diag", "stage=%s addr=%p heap_ok=%d stack_hwm=%u sample=%u/2",
             stage, addr, ok, (unsigned)uxTaskGetStackHighWaterMark(NULL), *budget);
}
#endif
