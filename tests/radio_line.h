// What our own radio has counted, as one line for tests/net and tests/tls
#pragma once
#include <stdio.h>
#include <string.h>
#include "pico/time.h"
#include "cyw_net_chip.h"

// The frames since the start, the rest since the last time. False = the chip did not answer
static inline bool radio_line(char *text, size_t size) {
    static uint32_t before;
    static const link_count_t none;
    link_count_t c;
    link_frames_t f;
    link_joined_t j;
    net_health_t h;
    uint32_t now = time_us_32(), us = now - before;
    if (cyw_net_chip_read_radio(&c) || cyw_net_chip_write_radio(&none) || cyw_net_chip_radio_count(&f) ||
        cyw_net_chip_read_joined(&j) || cyw_net_chip_read_health(&h))
        return false;
    before = now;
    const wmac_count_t *w = &f.mac;
    snprintf(text, size, "ms=%lu off_ms=%lu irq_percent=%lu deaf_us=%lu full=%lu up=%d dbm=%d good=%lu bad=%lu answered=%lu again=%lu "
             "rts=%lu cts=%lu rts_bad=%lu rts_again=%lu broken=%lu missing=%lu strange=%lu sent=%lu lost=%lu old=%lu wrong=%lu "
             "no_send=%lu waiting=%lu beacons=%lu beacon_ms=%lu ours_ms=%lu joins=%lu keys=%lu", us / 1000, w->off_us / 1000, (uint32_t)(c.cycles / 96ull * 100 / us),
             c.deaf / 96, c.full, j.up, j.dbm, w->good, w->bad, w->acknowledged, w->again, w->rts, w->cts, w->rts_bad, w->rts_again, w->broken, w->missing, w->strange, w->sent, w->lost,
             f.old, f.wrong, h.no_send, f.waiting, w->beacons, f.beacon_ms, f.ours_ms, f.joins, f.keys);
    static const char *const rate[] = {"48", "24", "12", "6", "54", "36", "18", "9", "1", "2", "5.5", "11"};
    for (int i = 0; i < 12; i++)  // at so many Mb/s: if they are few, the access point loses frames
        if (w->rates[i])
            snprintf(text + strlen(text), size - strlen(text), " at_%s=%lu", rate[i], w->rates[i]);
    static const char *const ours[] = {"1", "6", "12", "18", "24", "36", "48", "54"};
    snprintf(text + strlen(text), size - strlen(text), " sent_ms=%lu", w->sent_us / 1000);
    for (int i = 0; i < 8; i++)
        if (w->sent_at[i])
            snprintf(text + strlen(text), size - strlen(text), " sent_%s=%lu", ours[i], w->sent_at[i]);
    if (w->served)
        snprintf(text + strlen(text), size - strlen(text), " served=%lu late_us=%lu latest_us=%lu", w->served, w->late_us / w->served, w->latest_us);
    return true;
}
