// SPDX-License-Identifier: MIT
// The accessory of the tests on a board, for tests/homekit_board.py and homekit_ble_board.py. Commands on USB, with Enter:
//   set <number> <value>          from the application
//   cut <n>                       the board restarts in the next save: after erasing (1), in the middle of
//                                 a page (even numbers), after a page (odd ones), or at last after all
//   fail <n>                      the n-th save from now on fails, without touching the flash
//   stall <ms>                    the application does nothing for so long
//   forget                        forgets all pairings and restarts
//   restart
//   erase                         empties the store in the flash, and nothing is saved any more until the board restarts
//   state                         memory and times
// and those of board_net.h. The hardware watchdog restarts the board 8 s after the program stops.
#include "board.h"
#include <malloc.h>
#include <stdio.h>
#include <string.h>
#include "accessory.h"
#include "cyw/host.h"
#include "cyw_store.h"
#include "hardware/flash.h"
#include "hardware/watchdog.h"
#include "pico/stdlib.h"

enum { WATCHDOG_MS = 8000 };

static int home = -1;
static uint32_t cut, fails, saves, save_us;
static bool erased;

static int load(void *data, size_t bytes) {
    return homekit_flash.load(data, bytes);
}

static void __attribute__((noreturn)) restart(void) {
    watchdog_reboot(0, 0, 0);
    for (;;) {
    }
}

// Every writing of the flash comes here, see CMakeLists.txt. The flash has always finished when the board
// restarts: it keeps its power, and while it is busy the RP2040 cannot start from it
void __real_flash_range_erase(uint32_t at, size_t bytes);
void __real_flash_range_program(uint32_t at, const uint8_t *data, size_t bytes);

static void count_down(void) {
    if (cut && !--cut)
        restart();
}

void __wrap_flash_range_erase(uint32_t at, size_t bytes) {
    __real_flash_range_erase(at, bytes);
    count_down();
}

void __wrap_flash_range_program(uint32_t at, const uint8_t *data, size_t bytes) {
    uint8_t half[FLASH_PAGE_SIZE];
    memset(half, 0xff, sizeof half);
    memcpy(half, data, sizeof half / 2);
    if (cut == 1)
        __real_flash_range_program(at, half, sizeof half);
    count_down();
    __real_flash_range_program(at, data, bytes);
    count_down();
}

static int save(const void *data, size_t bytes) {
    if (erased || (fails && !--fails)) {
        errno = EIO;
        return -1;
    }
    uint32_t start = time_us_32();
    int e = homekit_flash.save(data, bytes);
    save_us = time_us_32() - start;
    saves++;
    if (cut)  // saved, but the chip does not hear of it
        restart();
    return e;
}

static const homekit_storage_t storage = {load, save};

int board_open(void) {
    int fd = homekit_open(&accessory, &storage);
    if (fd >= 0 && !cyw_nonblock(fd, true))
        home = fd;
    return home;
}

static void print_state(void) {
    printf("state ");
    board_print_chip();
    printf("paired=%d pico_heap=%u saves=%lu save_us=%lu\n", home < 0 ? -1 : homekit_paired(home),
           (unsigned)mallinfo().uordblks, saves, save_us);
}

static void command(const char *line) {
    int id;
    uint32_t ms;
    float value;
    if (sscanf(line, "set %d %f", &id, &value) == 2)
        printf("set %d\n", homekit_set_float(home, id, value) && homekit_set(home, id, value) ? errno : 0);
    else if (sscanf(line, "cut %lu", &cut) == 1)
        printf("cut\n");
    else if (sscanf(line, "fail %lu", &fails) == 1)
        printf("fail\n");
    else if (sscanf(line, "stall %lu", &ms) == 1) {
        printf("stall\n");
        sleep_ms(ms);
    } else if (!strcmp(line, "state"))
        print_state();
    else if (!strcmp(line, "forget")) {
        printf("forgets %d\n", homekit_forget(&homekit_flash));
        sleep_ms(20);
        restart();
    } else if (!strcmp(line, "erase")) {
        erased = true;
        printf("erased %d\n", cyw_store_erase() ? errno : 0);
    } else if (!strcmp(line, "restart"))
        restart();
    else if (!board_command(line))
        printf("unknown command\n");
}

static void read_usb(void) {
    static char line[100];
    static uint32_t n;
    int c = getchar_timeout_us(0);
    if (c == '\n') {
        line[n] = 0;
        if (n)
            command(line);
        memset(line, 0, sizeof line);
        n = 0;
    } else if (c >= ' ' && n < sizeof line - 1)
        line[n++] = c;
}

static void read_home(void) {
    homekit_event_t e;
    if (homekit_read(home, &e)) {
        if (errno != EAGAIN)
            printf("error %s\n", strerror(errno));
        return;
    }
    if (e.type == HOMEKIT_WRITTEN)
        printf("written %d %g\n", e.id, e.number);
    else if (e.type == HOMEKIT_IDENTIFY)
        printf("identify\n");
    else
        printf("paired %d\n", e.value);
}

int main(void) {
    stdio_init_all();
    watchdog_enable(WATCHDOG_MS, true);
    int e = board_start();
    for (uint32_t beat = 0;;) {
        watchdog_update();
        read_usb();
        board_turn();
        if (home >= 0)
            read_home();
        if (time_us_32() - beat > 500000) {
            beat = time_us_32();
            printf("ready %s, up %lu ms\n", e ? cyw_strerror(e) : "0", beat / 1000);
        }
    }
}
