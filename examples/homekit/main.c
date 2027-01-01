// SPDX-License-Identifier: MIT
// The LED of the Pico W as a light in HomeKit, for your own use: not certified by Apple. HomeKit
// runs in the Wi-Fi chip, over Wi-Fi with TCP and IP, or over Bluetooth LE. Commands on USB, with
// Enter:
//   1, 0               switches the light here, and the phones hear of it
//   forget             removes all pairings, becomes a new device and restarts
// Only over Wi-Fi:
//   n my network       its name
//   w my password      joins. Both stay in the RAM, and nothing of the password is shown
#include <stdio.h>
#include <string.h>
#include "cyw/host.h"
#include "cyw_homekit.h"
#include "hardware/watchdog.h"
#include "pico/stdlib.h"
#if CYW_BT_HOMEKIT
#include "cyw_bt.h"
#endif
#if !CYW_BT_HOMEKIT || CYW_NET_BLUETOOTH
#include "pico/cyw43_arch.h"
#endif

enum { LAMP };  // our own numbers

static const homekit_item_t items[] = {
    HOMEKIT_LIGHTBULB("LED"),
    HOMEKIT_ON(LAMP),
};

static const homekit_accessory_t accessory = {
    .name = "Pico LED",
    .category = HOMEKIT_CATEGORY_LIGHTBULB,
    .code = "518-32-746",  // choose your own: who knows it can pair
    .items = items,
    .count = count_of(items),
};

static int home = -1;
static bool lamp;
static absolute_time_t blinks_until;

static void put_led(bool on) {
#if CYW_BT_HOMEKIT && !CYW_NET_BLUETOOTH  // without Wi-Fi and its driver
    cyw_pin_out(CYW_LED, on);
#else
    cyw43_arch_gpio_put(CYW43_WL_GPIO_LED_PIN, on);
#endif
}

static void switch_lamp(bool on) {
    lamp = on;
    put_led(on);
}

static void open_home(void) {
    home = homekit_open(&accessory, &homekit_flash);
    if (home < 0 || cyw_nonblock(home, true) || homekit_set(home, LAMP, lamp))
        printf("no HomeKit: %s\n", strerror(errno));
    else
        printf("%s, setup code %s\n", homekit_paired(home) ? "paired" : "not paired", accessory.code);
}

#if CYW_BT_HOMEKIT
static int start(void) {
    const cyw_bt_config_t config = {.name = accessory.name};
    int e = cyw_bt_start(&config);
    if (!e)
        open_home();
    return e;
}

static bool network_command(const char *line) {
    return false;
}
#else
static int start(void) {
    return cyw_net_start();
}

static void join(const char *ssid, const char *password) {
    cyw_net_info_t info;
    char ip[INET_ADDRSTRLEN];
    if (cyw_net_join(ssid, password, 30000) || cyw_net_info(&info)) {
        printf("not joined: %s\n", strerror(errno));
        return;
    }
    printf("address %s, port %d\n", inet_ntop(AF_INET, &info.ip, ip, sizeof ip), HOMEKIT_PORT);
    if (home < 0)
        open_home();
}

static bool network_command(const char *line) {
    static char ssid[33];
    if (!strncmp(line, "n ", 2))
        snprintf(ssid, sizeof ssid, "%s", line + 2);
    else if (!strncmp(line, "w ", 2))
        join(ssid, line + 2);
    else
        return false;
    return true;
}
#endif

static void forget(void) {
    if (homekit_forget(&homekit_flash))
        printf("not forgotten: %s\n", strerror(errno));
    else
        watchdog_reboot(0, 0, 0);
}

static void command(const char *line) {
    if (!strcmp(line, "forget"))
        forget();
    else if ((!strcmp(line, "0") || !strcmp(line, "1")) && home >= 0) {
        switch_lamp(line[0] == '1');
        homekit_set(home, LAMP, lamp);
    } else if (!network_command(line))
        printf("unknown command, or not yet\n");
}

static void read_usb(void) {
    static char line[80];
    static uint32_t n;
    int c = getchar_timeout_us(0);
    if (c == '\r' || c == '\n') {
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
            printf("HomeKit: %s\n", strerror(errno));
        return;
    }
    switch (e.type) {
    case HOMEKIT_WRITTEN:
        switch_lamp(e.value);
        printf("light %s\n", e.value ? "on" : "off");
        break;
    case HOMEKIT_IDENTIFY:
        blinks_until = make_timeout_time_ms(3000);
        break;
    case HOMEKIT_PAIRED:
        printf(e.value ? "paired\n" : "not paired any more\n");
        break;
    }
}

static void blink(void) {
    static bool blinks;
    bool now = !time_reached(blinks_until);
    if (now || blinks)
        put_led(now ? to_ms_since_boot(get_absolute_time()) / 150 % 2 : lamp);
    blinks = now;
}

int main(void) {
    stdio_init_all();
    int e = start();
    for (;;) {
        if (e) {
            printf("no chip: %s\n", cyw_strerror(e));
            sleep_ms(1000);
            continue;
        }
        read_usb();
        if (home >= 0)
            read_home();
        blink();
        sleep_ms(1);
    }
}
