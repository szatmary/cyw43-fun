// The BLE device of examples/ble_bare on the Bluetooth CPU while the Wi-Fi firmware is connected and busy. Driven by
// tests/bt_core.py over USB, one letter a command. TCP port 5001: first byte D = the board swallows data, U = it sends.
#include <stdio.h>
#include <string.h>
#include "pico/stdlib.h"
#include "pico/bootrom.h"
#include "pico/cyw43_arch.h"
#include "pico/unique_id.h"
#include "lwip/tcp.h"
#include "cyw/program.h"
#include "cyw/regs.h"
#include "../../host/private.h"
#include "../../host/bt_loader.h"
#include "ble.h"
#include "side.h"

// ---- TCP -----------------------------------------------------------------------------------------

static uint8_t junk[TCP_MSS];

static void push(struct tcp_pcb *p) {
    while (tcp_sndbuf(p) >= TCP_MSS && tcp_sndqueuelen(p) < TCP_SND_QUEUELEN - 2 &&
           tcp_write(p, junk, TCP_MSS, 0) == ERR_OK) {
    }
    tcp_output(p);
}

static err_t on_sent(void *mode, struct tcp_pcb *p, u16_t n) {
    if ((uintptr_t)mode == 'U')
        push(p);
    return ERR_OK;
}

static err_t on_recv(void *mode, struct tcp_pcb *p, struct pbuf *b, err_t e) {
    if (!b) {
        tcp_arg(p, NULL);
        if (tcp_close(p) == ERR_OK)
            return ERR_OK;
        tcp_abort(p);
        return ERR_ABRT;
    }
    if (!mode)
        tcp_arg(p, mode = (void *)(uintptr_t) * (uint8_t *)b->payload);
    tcp_recved(p, b->tot_len);
    pbuf_free(b);
    return on_sent(mode, p, 0);
}

static err_t on_accept(void *a, struct tcp_pcb *p, err_t e) {
    if (e || !p)
        return ERR_VAL;
    tcp_arg(p, NULL);
    tcp_recv(p, on_recv);
    tcp_sent(p, on_sent);
    return ERR_OK;
}

static void serve(void) {
    cyw43_arch_lwip_begin();
    struct tcp_pcb *p = tcp_new();
    tcp_bind(p, IP_ADDR_ANY, 5001);
    tcp_accept(tcp_listen(p), on_accept);
    cyw43_arch_lwip_end();
}

// ---- Bluetooth CPU -------------------------------------------------------------------------------

// As cyw_bt_run(), but its mailbox is in the memory of the program next to the firmware
static int start_bt(void) {
    const cyw_program_t *p = &ble;
    enum { MHZ = 48 };
    uint32_t loader[sizeof bt_loader / 4], box = side_mailbox, found = 0;
    if (cyw_bt_owner != CYW_BT_FREE)
        return CYW_E_BT_BUSY;
    if (p->len > CYW_BT_RAM_BYTES)
        return CYW_E_TOO_BIG;
    for (uint32_t i = 0; i < count_of(loader); i++) {
        loader[i] = bt_loader[i];
        if (loader[i] == CYW_BT_BOX_ADDR + CYW_BT_SEES) {
            loader[i] = box + CYW_BT_SEES;
            found++;
        }
    }
    if (found != 1)
        panic("the loader has changed");
    cyw_w32(CYW_BT_WINDOW + BT_WLAN_PWRUP, 3);  // keeps the Wi-Fi RAM awake for the Bluetooth CPU
    sleep_ms(20);
    cyw_bt_owner = CYW_BT_PROGRAM;
    cyw_box_at[CYW_BT_CPU] = box;
    cyw_log_at[CYW_BT_CPU] = p->log ? box + sizeof(cyw_box_t) : 0;
    cyw_box_init(CYW_BT_CPU, MHZ, p);
    cyw_write(CYW_BT_WINDOW + CYW_BT_RAM2, loader, sizeof loader);
    cyw_w32(CYW_BT_WINDOW + BT_HOOK, CYW_BT_RAM2 | 1);
    int e = cyw_wait_state(CYW_BT_CPU, CYW_BT_WAITS);
    if (e)
        return e;
    cyw_w32(CYW_BT_WINDOW + BT_PLL_MULTIPLY, 1u << 24 | (MHZ * 655360 + 187) / 374);
    sleep_us(100);
    cyw_w32(CYW_BT_WINDOW + CYW_BT_BOX_POINTER, box + CYW_BT_SEES);
    cyw_write(CYW_BT_WINDOW + CYW_BT_RAM, p->image, p->len);
    cyw_w32(box + offsetof(cyw_box_t, state), CYW_BT_GO);
    return cyw_wait_state(CYW_BT_CPU, CYW_ALIVE);
}

static int start_ble(void) {
    int e = start_bt();
    if (e)
        return e;
    pico_unique_board_id_t id;
    pico_get_unique_board_id(&id);
    ble_shared_t s = {0};
    memcpy(s.address, id.id + 2, 6);
    ((uint8_t *)s.address)[5] |= 0xc0;  // a random static address
    strcpy(s.name, "Pico BT core");
    s.temperature = 42;  // what the PC must read
    side_write_shared(&s);
    return ble_start(side_shared);
}

// ---- Commands ------------------------------------------------------------------------------------

static void line(char *to, int size) {
    for (int n = 0;;) {
        int c = getchar_timeout_us(10000000);
        if (c < 0 || c == '\n') {
            to[n] = 0;
            return;
        }
        if (n < size - 1)
            to[n++] = c;
    }
}

static void state(void) {
    ble_shared_t s;
    uint32_t looks, on_wifi, set_back, beat = cyw_box(&ble).beat;
    side_read_shared(&s);
    side_read_looks(&looks);
    side_read_on_wifi(&on_wifi);
    side_read_set_back(&set_back);
    sleep_ms(20);
    int32_t rssi = 0;
    int e = cyw43_wifi_get_rssi(&cyw43_state, &rssi);
    printf("connected %lu connections %lu events %lu missed %lu led %lu looks %lu on_wifi %lu set_back %lu rssi %ld "
           "wifi_error %d alive %d\n",
           s.connected, s.connections, s.events, s.missed, s.led, looks, on_wifi, set_back, rssi, e,
           cyw_box(&ble).beat != beat);
}

static void result(const char *what, int e) {
    printf("%s %s (%d)\n", e ? "FAIL" : "ok  ", what, e);
}

int main(void) {
    stdio_init_all();
    bool on = false, served = false;
    for (;;) {
        int c = getchar_timeout_us(1000);
        if (on)
            cyw_print_log();
        if (c <= ' ')
            continue;
        if (c == '=')
            printf("SYNC\n");
        if (c == 'i' && !on) {  // Wi-Fi firmware and the program next to it
            int e = cyw43_arch_init();
            result("Wi-Fi firmware", e);
            if (!e) {
                cyw43_arch_enable_sta_mode();
                cyw43_wifi_pm(&cyw43_state, CYW43_NONE_PM);
                e = cyw_run(&side);
                result("program on the Wi-Fi CPU", e);
            }
            on = !e;
        }
        if (c == 'j' && on) {
            char name[33], key[65];
            line(name, sizeof name);
            line(key, sizeof key);
            int e = cyw43_arch_wifi_connect_timeout_ms(name, key, CYW43_AUTH_WPA2_AES_PSK, 20000);
            memset(key, 0, sizeof key);
            result("join", e);
            if (!e && !served) {
                serve();
                served = true;
            }
            printf("ip %s\n", ip4addr_ntoa(netif_ip4_addr(netif_list)));
        }
        if (c == 'b' && on)
            result("program on the Bluetooth CPU", start_ble());
        if (c >= '0' && c <= '2' && on)  // antenna: as the firmware sets it, Wi-Fi, Bluetooth
            result("antenna", side_antenna(c - '0'));
        if (c == 's' && on)
            state();
        if (c == 'B')
            reset_usb_boot(0, 0);
        printf("END\n");
    }
}
