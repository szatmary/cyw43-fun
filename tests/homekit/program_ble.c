// SPDX-License-Identifier: MIT
// The engine of HomeKit on Bluetooth LE as a program on a PC, without a radio, for
// tests/homekit_ble_native.py: program_ble <file of the store>. Commands, each with one line as the
// answer:
//   table                    "service type", "characteristic type iid", ... in the order of GATT
//   link 0|1                 a phone goes or comes
//   subscribe <i> 0|1
//   write <i> <hex>          ok, or refused
//   read <i> <size>          the value in hex, or refused. Waits until there is one
//   event                    the next characteristic that sends an indication, or -1
//   air                      interval, advertisement and scan response
//   set <number> <value>     from the application
//   skip <ms>                moves the clock
//   saved                    how often it was saved
// What the application hears comes after the answer, in the same line, and "gone" if the engine has
// ended the connection.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "accessory.h"
#include "hk_ble.h"

static hk_ble_t h;
static uint32_t skipped, saves;
static bool gone;
static const char *path;

static uint32_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000 + skipped;
}

static void check(bool good, const char *what) {
    if (good)
        return;
    perror(what);
    exit(1);
}

static void save(void) {
    if (h.hk.store_wanted == h.hk.store_saved)
        return;
    FILE *f = fopen(path, "wb");
    check(f && fwrite(&h.hk.store, sizeof h.hk.store, 1, f) == 1 && !fclose(f), path);
    h.hk.store_saved = h.hk.store_wanted;
    saves++;
}

static void turn(void) {
    hk_work(&h.hk);
    save();
    if (hk_ble_poll(&h, now_ms())) {
        hk_ble_link(&h, false, now_ms());
        gone = true;
    }
}

static void put_hex(const uint8_t *p, uint32_t n) {
    for (uint32_t i = 0; i < n; i++)
        printf("%02x", p[i]);
}

static uint32_t from_hex(const char *text, uint8_t *to, uint32_t size) {
    uint32_t n = 0;
    for (unsigned b; n < size && sscanf(text + 2 * n, "%2x", &b) == 1; n++)
        to[n] = b;
    return n;
}

static void print_table(void) {
    const hk_table_t *t = &h.hk.table;
    for (uint32_t s = 0, i = 0; s < t->services; s++) {
        printf("s %x %u,", t->service[s].type, hk_service_iid(&h.hk, s));
        for (uint32_t end = i + t->service[s].count; i < end; i++)
            printf("c %x %u,", t->characteristic[i].type, hk_characteristic_iid(&h.hk, i));
    }
}

static void read_value(uint32_t i, uint32_t size) {
    uint8_t *to = malloc(size);  // so that the sanitizer sees its end
    int n;
    while ((n = hk_ble_read(&h, i, to, size, now_ms())) == HK_BLE_LATER)
        turn();
    if (n < 0)
        printf("refused");
    else
        put_hex(to, n);
    free(to);
}

static void write_value(uint32_t i, const char *hex) {
    uint32_t n = strlen(hex) / 2;
    uint8_t *data = malloc(n ? n : 1);
    from_hex(hex, data, n);
    printf(hk_ble_write(&h, i, data, n, now_ms()) ? "ok" : "refused");
    free(data);
}

static void print_air(void) {
    static hk_ble_advertisement_t a;  // the last one stays on air
    hk_ble_advertise(&h, &a);
    printf("%u ", a.interval_ms);
    put_hex(a.data, a.bytes);
    printf(" ");
    put_hex(a.response, a.response_bytes);
}

static void print_event(void) {
    int i = hk_ble_event(&h);
    printf("%d", i);
    if (i >= 0)
        hk_ble_event_sent(&h, i);
}

static void command(char *line) {
    static char hex[2100];
    unsigned i, v;
    float f;
    if (sscanf(line, "link %u", &v) == 1) {
        hk_ble_link(&h, v, now_ms());
        printf("ok");
    } else if (sscanf(line, "subscribe %u %u", &i, &v) == 2) {
        hk_ble_subscribed(&h, i, v);
        printf("ok");
    } else if (sscanf(line, "write %u %2099s", &i, hex) == 2) {
        write_value(i, hex);
    } else if (sscanf(line, "read %u %u", &i, &v) == 2) {
        read_value(i, v);
    } else if (sscanf(line, "set %u %f", &i, &f) == 2) {
        hk_value_t value = {.f = f};
        if (!hk_is_float(&h.hk, i))
            value.i = f;
        printf("%d", hk_set(&h.hk, i, value));
    } else if (sscanf(line, "skip %u", &v) == 1) {
        skipped += v;
        printf("ok");
    } else if (!strncmp(line, "table", 5)) {
        print_table();
    } else if (!strncmp(line, "event", 5)) {
        print_event();
    } else if (!strncmp(line, "air", 3)) {
        print_air();
    } else if (!strncmp(line, "saved", 5)) {
        printf("%u", saves);
    }
}

static void tell(void) {
    uint32_t id;
    hk_value_t v;
    while (hk_take_written(&h.hk, &id, &v))
        printf("|written %u %g", id, hk_is_float(&h.hk, id) ? v.f : v.i);
    if (h.hk.news & HK_NEWS_IDENTIFY)
        printf("|identify");
    if (h.hk.news & HK_NEWS_PAIRED)
        printf("|paired %d", hk_paired(&h.hk));
    if (gone)
        printf("|gone");
    h.hk.news = 0;
    gone = false;
}

int main(int count, char **arguments) {
    static char line[2200];
    hk_table_t table;
    hk_store_t store = {0};
    uint8_t random[64];
    check(count == 2, "arguments");
    path = arguments[1];
    FILE *f = fopen(path, "rb");
    if (f) {
        check(fread(&store, sizeof store, 1, f) == 1, path);
        fclose(f);
    }
    arc4random_buf(random, sizeof random);
    check(!homekit_table(&accessory, &table), "homekit_table");
    check(hk_start(&h.hk, &table, &store, random, sizeof random), "hk_start");
    hk_ble_start(&h, now_ms());
    while (fgets(line, sizeof line, stdin)) {
        command(line);
        turn();
        tell();
        printf("\n");
        fflush(stdout);
    }
}
