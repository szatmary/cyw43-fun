# TCP, UDP, TLS and more in the Wi-Fi chip, with HTTP and MQTT on top

The whole network stack runs on the CPU in the Wi-Fi chip, next to the vendor firmware. The Pico has file descriptors and moves bytes, with the calls that you know from POSIX. It has no network stack of its own.

## A first program

`main.c` greets everybody who connects to port 7777 and sends back what comes in:

```c
#include <stdio.h>
#include <string.h>
#include "cyw_net.h"
#include "pico/stdlib.h"

int main(void) {
    stdio_init_all();
    if (cyw_net_start() || cyw_net_join("my network", "my password", 30000)) {
        printf("no network: %s\n", strerror(errno));
        return 1;
    }
    int server = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in any = {.sin_family = AF_INET, .sin_port = htons(7777)};
    bind(server, (struct sockaddr *)&any, sizeof any);
    listen(server, 4);
    for (;;) {
        int fd = accept(server, NULL, NULL), n;
        char data[512];
        send(fd, "hello\n", 6, 0);
        while ((n = recv(fd, data, sizeof data, 0)) > 0)
            send(fd, data, n, 0);
        cyw_closesocket(fd);
    }
}
```

`CMakeLists.txt`:

```cmake
cmake_minimum_required(VERSION 3.13)
set(PICO_BOARD pico_w)
include($ENV{PICO_SDK_PATH}/pico_sdk_init.cmake)
project(hello C CXX ASM)
pico_sdk_init()
include(/path/to/cyw43-fun/cyw43_fun.cmake)
include(/path/to/cyw43-fun/cmake/net.cmake)
add_executable(hello main.c)
target_link_libraries(hello cyw_net)
pico_enable_stdio_usb(hello 1)
pico_add_extra_outputs(hello)
```

What differs from POSIX:

- A socket ends with `cyw_closesocket()`.
- `cyw_nonblock(fd, true)` stands for `fcntl()` with `O_NONBLOCK`, and `cyw_resolve()` for `getaddrinfo()`.
- Every call also has a name with `cyw_`. With `CYW_NET_NO_POSIX_NAMES` defined, only these exist.
- IPv4 only. All calls come from one core, and not from interrupts.

[cyw_net.h](../pico/sockets/cyw_net.h) describes every call and its errors.

## Options

All are off at first. `cmake -DCYW_NET_HTTP=ON`, for example, switches one on.

| Option | What it adds | Described in |
|---|---|---|
| `CYW_NET_HTTP` | HTTP client and server | [cyw_http.h](../pico/http/cyw_http.h) |
| `CYW_NET_HTTP_GZIP` | the HTTP client takes replies packed with gzip. Needs 32 KB of RAM while it does | `http_unpack_window()` in [cyw_http.h](../pico/http/cyw_http.h) |
| `CYW_NET_TLS` | TLS 1.2 client for HTTPS, MQTT and sockets. Needs BearSSL and micro-ecc | [cyw_tls.h](../pico/tls/cyw_tls.h) |
| `CYW_NET_MQTT` | MQTT client | [cyw_mqtt.h](../pico/mqtt/cyw_mqtt.h) |
| `CYW_NET_MDNS` | a name such as `lamp.local`, and services that others find | [cyw_mdns.h](../addons/mdns/cyw_mdns.h) |
| `CYW_NET_AP` | a Wi-Fi network of its own with a DHCP server | [cyw_ap.h](../addons/ap/cyw_ap.h) |
| `CYW_NET_ESPHOME` | a device for Home Assistant | [cyw_esphome.h](../addons/esphome/cyw_esphome.h) |
| `CYW_NET_HOMEKIT` | a HomeKit accessory, not certified by Apple | [homekit](../addons/homekit) |
| `CYW_NET_ESPNOW` | ESP-NOW messages next to the sockets | [espnow.h](../addons/espnow/espnow.h) |
| `CYW_NET_BLUETOOTH` | Bluetooth LE with pairing next to the sockets | [bluetooth](../addons/bluetooth) |
| `CYW_FIRMWARE_COMPRESSED` | packs the firmware: less flash, a slower start | [Less flash](#less-flash) |
| `CYW_NET_TIGHT` | our own TCP/IP in place of lwIP. Sockets, HTTP and TLS; not with MQTT, mDNS, the access point, HomeKit, ESPHome or Bluetooth | [tcpip.md](tcpip.md) |
| `CYW_NET_BARE` | an experiment: our own firmware in place of the vendor's, WPA2 only. Not with the access point, Bluetooth or ESP-NOW | [own-firmware.md](own-firmware.md) |

Bluetooth has its own options, described in [bluetooth.cmake](../addons/bluetooth/bluetooth.cmake):

| Option | Default | |
|---|---|---|
| `CYW_BT_BONDING` | on | pairing, with keys that stay in flash |
| `CYW_BT_HOMEKIT` | off | a HomeKit accessory over Bluetooth LE. Not together with `CYW_NET_HOMEKIT` |
| `CYW_BT_CLASSIC` | off | classic Bluetooth too. Not together with TCP/IP |

Some sizes can be changed the same way, for example `cmake -DHTTP_HEAD_MAX=3072`. Those of the sockets are in [Memory for sockets](#memory-for-sockets).

| Setting | Default | |
|---|---:|---|
| `HTTP_HEAD_MAX` | 2048 | bytes of all headers of a request or reply, at most 8192. HTTP takes this much RAM of the Pico for each socket, as a power of two |
| `CYW_NET_TLS_CONNECTIONS` | 1 | at a time. Each further one takes 11 KB of the chip and 12 KB of the Pico, with `CYW_NET_TIGHT` 0.5 KB of the chip |
| `CYW_NET_MDNS_SERVICES` | 3 | at a time |
| `CYW_NET_ESPHOME_CLIENTS` | 3 | at a time |
| `CYW_NET_AP_LEASES` | 16 | addresses that the DHCP server has |
| `CYW_NET_AP_LEASE_S` | 600 | seconds for which it gives an address |
| `CYW_NET_BLOCKS` | 32, 56 or 10 | with `CYW_NET_TIGHT`: blocks of 1600 bytes for all data that waits, see [tcpip.md](tcpip.md#one-pool-for-everything-that-waits). 32 with `CYW_NET_BARE`, 56 with TLS too, 10 with the vendor firmware |
| `CYW_NET_TIME_SERVER` | `pool.ntp.org` | with TLS: the server that the chip asks for the time, which certificates need |

The programs for the chip are built with `arm-none-eabi-gcc`, also for a Pico 2 W in RISC-V mode. If CMake does not find it, give its path
with `-DCYW_GCC=...`.

Not every combination fits into the chip; the build prints what the program needs. [Memory for sockets](#memory-for-sockets) tells how to make it smaller. TLS does not go together with Bluetooth, ESPHome or HomeKit.

## Memory for sockets

Four CMake settings decide how much memory the sockets take in the chip, for example `cmake -DCYW_NET_SOCKETS=4 -DCYW_NET_RX_BYTES=4096 ...`. They apply to all sockets alike. HomeKit and ESPHome have smaller defaults, in brackets; with HomeKit over Bluetooth it is 3 sockets and 4 packets. With TLS the defaults are 3 sockets, 4096 bytes to receive and 8 packets; with `CYW_NET_TIGHT` it stays 8 sockets.

| Setting | Default | Allowed | |
|---|---:|---|---|
| `CYW_NET_SOCKETS` | 8 (9) | 1 to 32 | open at a time, also the ones that listen |
| `CYW_NET_RX_BYTES` | 8192 (2048) | 2048 to 16384, a power of two | receive buffer of each socket; a small one makes downloads slower. Also the longest MQTT message that can be received |
| `CYW_NET_TX_BYTES` | 4096 (2048) | 2048 to 32768, a power of two | send buffer of each socket; also the longest head of an HTTP reply or MQTT message |
| `CYW_NET_PACKETS` | 12 (8) | 4 to 15 | received packets that can wait, 1.5 KB each |

The build prints what the program needs. About 195 KB are available, or 175 KB with Bluetooth; `cyw_run()` returns `CYW_E_TOO_BIG` if it does not fit. Examples:

| | KB |
|---|---:|
| sockets only, defaults | 170 |
| 4 sockets | 118 |
| 4 sockets, buffers of 2048 bytes, 6 packets | 77 |
| the same with Bluetooth LE, HTTP, MQTT and ESP-NOW | 139 |

## Less flash

With `-DCYW_FIRMWARE_COMPRESSED=ON`, off by default, the Wi-Fi firmware and the programs for the Wi-Fi CPU are stored packed (LZMA). The chip unpacks them itself before they start, so the Pico needs no RAM for it, with one exception below. `tests/net` takes 258 KB of flash instead of 378 KB; the start of Wi-Fi takes 0.43 s longer, 1.21 s instead of 0.78 s, and the start of a small program 28 ms longer. `cyw_net_start()` takes 1.37 s instead of 0.83 s in all. The free memory in the chip stays the same (all measured on a Pico W). If the packed bytes in flash are damaged, nothing starts and `cyw_run()` returns `CYW_E_DAMAGED`.

A large program with little memory for variables leaves the chip no room to unpack it. The build notices that and lets the Pico unpack it while it loads; it prints `the Pico unpacks it`. An example is TLS when buffers and packets are as small as allowed: 88 KB, packed 58 KB. With a program of 97 KB `cyw_run()` took 0.60 s instead of 0.08 s (measured on a Pico W at 125 MHz), 6 to 8 ms for each KB of the program, so mind a watchdog. Meanwhile it takes 13 KB of the heap, 16 KB where `malloc()` has to enlarge it. Without that memory it returns `CYW_E_NO_MEMORY` if the project defines `PICO_MALLOC_PANIC=0`; by default `malloc()` of pico-sdk panics. Programs that would save less than 4 KB stay as they are.

The build tries many settings of the packer for each image and keeps the smallest result. That takes up to half a minute for an image that is new; for the others `.cache/pack` in the checkout of cyw43-fun knows the setting ([compression.md](compression.md#built-in-the-best-setting-of-the-encoder-for-each-image)).

Programs for the Bluetooth CPU and the Bluetooth firmware stay as they are. The packed firmware keeps its separate licence.

## Examples

Get a page, with `https://` too if `CYW_NET_TLS` is on:

```c
static char page[4096];
int status = http_get("http://example.com/", page, sizeof page);
printf("%d: %s\n", status, status < 0 ? strerror(errno) : page);
```

Get it packed, with `CYW_NET_HTTP_GZIP`. Most servers send text four times smaller then, so the radio is on for a quarter of the
time. The 32 KB are what a server may copy from; [compression.md](compression.md#gzip-for-http) says what happens with less:

```c
static uint8_t window[32768];
http_unpack_window(window, sizeof window);
int status = http_get("http://example.com/", page, sizeof page);  // as before: the page is unpacked
http_unpack_window(NULL, 0);                                      // the memory is yours again
```

Talk only to a server with a known key, whoever has signed its certificate; [cyw_tls.h](../pico/tls/cyw_tls.h) says how to
get the hash. It also works for sockets with `cyw_tls_on_verify()` and for MQTT with the option `tls_verify`:

```c
static int only_my_server(void *arg, int first_fault, const uint8_t key_hash[32]) {
    return memcmp(key_hash, arg, 32) ? EPERM : 0;
}
int fd = http_open_verify("GET", "https://device.local/", NULL, 0, only_my_server, (void *)its_key_hash);
```

Never return 0 because of the kind of the fault: each one except `ESTALE` may hide that nobody trusted has signed.

A web server:

```c
static void hello(int fd, const http_head_t *request) {
    http_reply_text(fd, 200, "text/plain", "hello\n");
}
static const http_route_t routes[] = {{"GET", "/", hello}};

int server = http_listen(80);
for (;;)
    http_serve(server, routes, 1);
```

MQTT:

```c
int fd = mqtt_open("192.168.1.10", 1883, NULL);
mqtt_subscribe(fd, "lamp/set", 1);
mqtt_publish(fd, "lamp/state", "on", 2, 1, true);
static mqtt_message_t message;
char data[64];
while (mqtt_receive(fd, &message, data, sizeof data) >= 0)
    printf("%s: %s\n", message.topic, data);
```

A network of its own, where the board is http://192.168.4.1/:

```c
cyw_net_start();
cyw_net_ap("My lamp", "secret password", 0);
```

UDP, and waiting for several sockets at once:

```c
int fd = socket(AF_INET, SOCK_DGRAM, 0);
struct sockaddr_in any = {.sin_family = AF_INET, .sin_port = htons(5000)}, from;
bind(fd, (struct sockaddr *)&any, sizeof any);
struct pollfd all[] = {{.fd = fd, .events = POLLIN}};
while (cyw_poll(all, 1, 1000) >= 0) {
    static char data[1472];
    socklen_t bytes = sizeof from;
    if (all[0].revents & POLLIN) {
        int n = recvfrom(fd, data, sizeof data, 0, (struct sockaddr *)&from, &bytes);
        sendto(fd, data, n, 0, (struct sockaddr *)&from, bytes);
    }
}
```

Complete programs: [web_server](../examples/web_server), [tls](../examples/tls), [wifi_setup](../examples/wifi_setup), [esphome](../examples/esphome) and [homekit](../examples/homekit).

## Power saving and broadcasts

`cyw_net_start()` leaves the radio in the power saving mode that pico-sdk uses by default. In it a board missed about 1 of
10 broadcasts from a PC, often several in a row; without it 0 of 1000. This matters to programs that wait for broadcasts
or want to be found by mDNS at the first try. Switch it off after `cyw_net_start()`; the radio then takes more power:

```c
#include "pico/cyw43_arch.h"

cyw43_wifi_pm(&cyw43_state, CYW43_NONE_PM);
```

Nobody sends a lost broadcast again, so some can get lost in any case.

## When something goes wrong

- `cyw_net_join()` tells the reason with `errno`: `EACCES` is a wrong password, `ENOENT` means that there is no such network.
- After a loss the board gets back into the network on its own. Connections can end with an error meanwhile; make new ones.
- Most calls wait for as long as it takes. `SO_RCVTIMEO` and `SO_SNDTIMEO` set a limit.
- `EIO` means that the program in the chip has stopped or does not answer. `cyw_print_log()` tells more.

[protocols.md](protocols.md) explains how it works inside, and what was measured.
