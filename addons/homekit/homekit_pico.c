// SPDX-License-Identifier: MIT
#include "homekit_pico.h"
#include <string.h>

homekit_event_t homekit_event(const homekit_news_t *news) {
    homekit_event_t e = {.id = news->id, .value = news->value, .number = news->value};
    if (news->is_float) {
        memcpy(&e.number, &news->value, sizeof e.number);
        e.value = e.number;
    }
    e.type = news->kind == HOMEKIT_NEWS_WRITTEN    ? HOMEKIT_WRITTEN
             : news->kind == HOMEKIT_NEWS_IDENTIFY ? HOMEKIT_IDENTIFY
                                                   : HOMEKIT_PAIRED;
    return e;
}

int homekit_forget(const homekit_storage_t *storage) {
    static const hk_store_t nothing;
    return storage->save(&nothing, sizeof nothing);
}
