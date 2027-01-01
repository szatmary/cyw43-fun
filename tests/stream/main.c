// SPDX-License-Identifier: MIT
// TCP next to Bluetooth LE, for tests/stream.py. Commands on USB, with Enter, and those of board_net.h:
//   le 0|1    advertises, every 20 ms at first. Only with CYW_NET_BLUETOOTH
//   loss <n>  drops n of 256 frames in each direction
//   state     counters of the chip, all since the start
#include <stdio.h>
#include <string.h>
#include "board_net.h"
#include "board_stream.h"
#include "cyw/host.h"
#include "cyw/program.h"
#include "cyw_net_chip.h"
#include "hardware/watchdog.h"
#include "pico/cyw43_arch.h"
#include "pico/stdlib.h"
#if CYW_NET_BLUETOOTH
#include "cyw_bt.h"
#endif

static int start(void) {
    int e = cyw_net_start();
#if CYW_NET_BLUETOOTH
    const cyw_bt_config_t config = {.name = "Stream test", .io = CYW_BT_NO_INPUT_OUTPUT};
    if (!e)
        e = cyw_bt_start(&config);
#endif
    return e;
}

void board_joined(const char *ip) {
    if (board_stream_open())
        printf("no stream: %s\n", strerror(errno));
    else
        printf("open %s\n", ip);
}

static uint32_t ask_firmware(uint32_t number) {
    uint32_t answer[3] = {0};
    cyw43_ioctl(&cyw43_state, number << 1, sizeof answer, (uint8_t *)answer, CYW43_ITF_STA);
    return answer[0];
}

static void print_state(void) {
    enum { GET_RATE = 12, GET_ACCESS_POINT = 23, GET_CHANNEL = 29 };

    net_health_t h;
    // Version 10 of the firmware's counters: 1 = frames, 3 = sent again on the air. 108 seems to be the ones it has
    // given up: it goes up together with tcp_timeouts
    static union {
        char name[9];
        uint32_t count[212];
    } air;
    memset(&air, 0, sizeof air);
    strcpy(air.name, "counters");
    uint8_t a[6] = {0};
    if (cyw_net_chip_read_health(&h) ||
        cyw43_ioctl(&cyw43_state, CYW43_IOCTL_GET_VAR, sizeof air, (uint8_t *)&air, CYW43_ITF_STA)) {
        printf("state no_answer=1\n");
        return;
    }
#if CYW_NET_BLUETOOTH
    cyw_bt_address(a);
#endif
    int32_t rssi = 0;
    cyw43_wifi_get_rssi(&cyw43_state, &rssi);
    printf("state address=%02x%02x%02x%02x%02x%02x frames_in=%lu frames_out=%lu no_room=%lu no_send=%lu timeouts=%lu "
           "resent_fast=%lu longest_rto=%lu air_frames=%lu air_resent=%lu air_failed=%lu rssi=%ld "
           "channel=%lu rate=%lu access_point=%02lx\n",
           a[0], a[1], a[2], a[3], a[4], a[5], h.frames_in, h.frames_out, h.no_room, h.no_send, h.tcp_timeouts,
           h.tcp_fast, h.tcp_rto_ms, air.count[1], air.count[3], air.count[108], rssi, ask_firmware(GET_CHANNEL), ask_firmware(GET_RATE) / 2,
           ask_firmware(GET_ACCESS_POINT) >> 24);
    h.tcp_rto_ms = 0;
    cyw_net_chip_write_health(&h);
}

static void command(const char *line) {
    uint32_t n;
    if (!strcmp(line, "state"))
        print_state();
    else if (sscanf(line, "loss %lu", &n) == 1)
        printf("loss %d\n", cyw_net_chip_write_loss(n));
#if CYW_NET_BLUETOOTH
    else if (!strncmp(line, "le ", 3))
        printf("le %d\n", cyw_bt_advertise(line[3] == '1'));
#endif
    else if (!board_net_command(line))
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

int main(void) {
    stdio_init_all();
    watchdog_enable(8000, true);
    board_net_start();
    int e = start();
    for (uint32_t beat = 0;;) {
        watchdog_update();
        read_usb();
        board_net_turn();
        board_stream_turn();
        if (time_us_32() - beat > 500000) {
            beat = time_us_32();
            printf("ready %s, up %lu ms\n", e ? cyw_strerror(e) : "0", beat / 1000);
        }
    }
}
