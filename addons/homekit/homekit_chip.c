// SPDX-License-Identifier: MIT
#include "homekit_chip.h"

homekit_news_t homekit_take(hk_t *hk) {
    homekit_news_t news = {.kind = HOMEKIT_NO_NEWS};
    hk_value_t v;
    uint32_t id;
    if (hk->news & HK_NEWS_PAIRED) {
        hk->news &= ~HK_NEWS_PAIRED;
        news.kind = HOMEKIT_NEWS_PAIRED;
        news.value = hk_paired(hk);
    } else if (hk->news & HK_NEWS_IDENTIFY) {
        hk->news &= ~HK_NEWS_IDENTIFY;
        news.kind = HOMEKIT_NEWS_IDENTIFY;
    } else if (hk_take_written(hk, &id, &v)) {
        news.kind = HOMEKIT_NEWS_WRITTEN;
        news.id = id;
        news.value = v.i;
        news.is_float = hk_is_float(hk, id);
    }
    return news;
}

bool homekit_put(hk_t *hk, uint32_t id, int32_t bits, bool is_float) {
    hk_value_t v = {.i = bits};
    if (is_float != hk_is_float(hk, id)) {
        if (is_float)
            return false;
        v.f = bits;
    }
    return hk_set(hk, id, v);
}
