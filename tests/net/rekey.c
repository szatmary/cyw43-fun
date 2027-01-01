// The Pico side of tests/rekey.py, see rekey_chip.c, and a list of what the Wi-Fi firmware tells.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pico/cyw43_arch.h"
#include "socket.h"
#include "ops.h"
#include "rekey.h"

static int prepare(void) {
    bool good = false;
    int e = cyw_net_chip_rekey_prepare(&good);
    return e ? e : good ? CYW_OK : CYW_E_NOT_STARTED;
}

static int once(uint32_t what) {
    bool good = false;
    int e = cyw_net_chip_rekey_once(what, &good);
    return e ? e : good ? CYW_OK : CYW_E_BUSY;
}

void do_rekey(char **a, int n) {
    rekey_count_t c;
    uint32_t what = !strcmp(a[n - 1], "pair") ? REKEY_PAIR : REKEY_GROUP;
    int e = !strcmp(a[0], "prepare") ? prepare()
            : !strcmp(a[0], "once")  ? once(what)
            : !strcmp(a[0], "every") ? cyw_net_chip_rekey_every(n > 1 ? strtoul(a[1], NULL, 0) : 0, what)
                                     : CYW_OK;
    e = e ? e : cyw_net_chip_read_rekey_count(&c);
    if (e)
        ops_fail("CHIP", " %d %s", e, cyw_strerror(e));
    else
        ops_ok("group=%lu pair=%lu unanswered=%lu devices=%lu index=%lu", c.group, c.pair, c.unanswered, c.devices, c.index);
}

static struct {
    uint32_t type, status, reason, flags;
} events[128];
static volatile uint32_t events_in;
static uint32_t events_out;

static void watch(const cyw43_async_event_t *e) {
    if (e->event_type == CYW43_EV_ESCAN_RESULT)
        return;
    uint32_t i = events_in % count_of(events);
    events[i].type = e->event_type;
    events[i].status = e->status;
    events[i].reason = e->reason;
    events[i].flags = e->flags;
    __compiler_memory_barrier();
    events_in++;
}

void do_events(char **a, int n) {
    char text[count_of(events) * 24] = "";
    uint32_t count = events_in - events_out;
    net_wifi_watch = watch;  // from the first call on
    for (; events_out != events_in && count <= count_of(events); events_out++) {
        uint32_t i = events_out % count_of(events);
        size_t at = strlen(text);
        snprintf(text + at, sizeof text - at, " %lu/%lu/%lu/%lu", events[i].type, events[i].status, events[i].reason,
                 events[i].flags);
    }
    events_out = events_in;
    ops_ok("%lu%s", count, text);
}
