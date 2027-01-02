// SPDX-License-Identifier: MIT
#include "homekit_flash.h"
#include <errno.h>
#include <string.h>
#include "cyw_store.h"

enum { VERSION = 1 };

static int load(void *data, size_t bytes) {
    int n = cyw_store_get(CYW_STORE_HOMEKIT, VERSION, data, bytes);
    if (n == (int)bytes)
        return 1;
    memset(data, 0, bytes);  // a record of another size is none
    return n < 0 && errno != EMSGSIZE ? -1 : 0;
}

static int save(const void *data, size_t bytes) {
    return cyw_store_set(CYW_STORE_HOMEKIT, VERSION, data, bytes);
}

const homekit_storage_t homekit_flash = {load, save};
