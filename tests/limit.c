// A command over its limit ends in a restart, and that destroys all that could say why. So a call that still waits for a
// socket then tells it before, twice: what is not the same has moved meanwhile. Linked with --wrap=net_others, which each
// such call runs, see pico/sockets/others.c, and with --wrap=net_look_at for http_accept(), which looks at all sockets itself
#include "limit.h"
#include <stdio.h>
#include "hardware/watchdog.h"
#include "pico/stdlib.h"
#include "cyw/program.h"
#include "cyw_net.h"
#include "cyw_net_chip.h"
#include "socket.h"
#if CYW_NET_BARE
#include "radio_line.h"
#endif

enum { WATCHDOG_MS = 3000, FEED_MS = 250, FIRST_MS = 12000, SECOND_MS = 4000 };  // the last two: before the limit
static volatile uint32_t limit_ms;  // the watchdog is fed until this time
static uint32_t tell_ms;

static int32_t left(uint32_t until) {
    return until - to_ms_since_boot(get_absolute_time());
}

static bool feed(repeating_timer_t *timer) {
    if (left(limit_ms) > 0)
        watchdog_update();
    return true;
}

void limit_begin(void) {
    static repeating_timer_t timer;
    hard_assert(add_repeating_timer_ms(FEED_MS, feed, NULL, &timer));
    watchdog_enable(WATCHDOG_MS, true);
}

void limit_set(uint32_t seconds) {
    limit_ms = to_ms_since_boot(get_absolute_time()) + seconds * 1000;
    tell_ms = FIRST_MS;
}

void limit_tell(void) {
    printf("%ld ms before the limit\n", (long)left(limit_ms));
    cyw_print_log();
#if CYW_NET_BARE
    char text[1000];
    if (radio_line(text, sizeof text))
        puts(text);
#endif
#if CYW_NET_TIGHT
    for (int i = 0; i < CYW_NET_SOCKETS; i++) {
        net_watch_t w;
        if (cyw_net_chip_inspect(i, &w) || !w.state)
            continue;
        printf("socket %d: state %lu sent %lu unsent %lu window %lu congestion %lu tries %lu rto %lu stuck %lu heard %lu "
               "heard_data %lu offered %lu unread %lu after_gap %lu\n", i, w.state, w.sent, w.unsent, w.window, w.congestion,
               w.tries, w.rto, w.stuck, w.heard, w.heard_data, w.offered, w.unread, w.after_gap);
        printf("    rx_in %lu rx_out %lu tx_in %lu tx_out %lu tx_wanted %lu record %lu waits %lu owner %lu, blocks: free %lu out %lu "
               "kept %lu no_room %lu, timeouts %lu fast %lu round %lu\n", w.rx_in, w.rx_out, w.tx_in, w.tx_out, w.tx_wanted,
               w.record, w.waits, w.owner, w.free, w.out, w.kept, w.no_room, w.timeouts, w.fast, w.round);
    }
#endif
}

static void look_at_limit(void) {
    if (tell_ms && left(limit_ms) < (int32_t)tell_ms) {
        tell_ms = tell_ms == FIRST_MS ? SECOND_MS : 0;
        limit_tell();
    }
}

int __real_net_others(void);
int __wrap_net_others(void) {
    look_at_limit();
    return __real_net_others();
}

int __real_net_look_at(int first, int count, net_status_t *s);
int __wrap_net_look_at(int first, int count, net_status_t *s) {
    look_at_limit();
    return __real_net_look_at(first, count, s);
}
