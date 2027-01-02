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
cmake_minimum_required(VERSION 3.20)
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
- IPv4 only. All calls come from one core, with interrupts on, and not from interrupts.

[cyw_net.h](../pico/sockets/cyw_net.h) describes every call and its errors.

## Options

All are off at first. `cmake -DCYW_NET_HTTP=ON`, for example, switches one on.

| Option | What it adds | Described in |
|---|---|---|
| `CYW_NET_HTTP` | HTTP client and server | [cyw_http.h](../pico/http/cyw_http.h) |
| `CYW_NET_TLS` | TLS 1.2 client for HTTPS, MQTT and sockets. Needs BearSSL and micro-ecc | [cyw_tls.h](../pico/tls/cyw_tls.h) |
| `CYW_NET_MQTT` | MQTT client | [cyw_mqtt.h](../pico/mqtt/cyw_mqtt.h) |
| `CYW_NET_MDNS` | a name such as `lamp.local`, and services that others find | [cyw_mdns.h](../addons/mdns/cyw_mdns.h) |
| `CYW_NET_AP` | a Wi-Fi network of its own with a DHCP server | [cyw_ap.h](../addons/ap/cyw_ap.h) |
| `CYW_NET_ESPHOME` | a device for Home Assistant | [cyw_esphome.h](../addons/esphome/cyw_esphome.h) |
| `CYW_NET_HOMEKIT` | a HomeKit accessory, not certified by Apple | [homekit](../addons/homekit) |
| `CYW_NET_ESPNOW` | ESP-NOW messages next to the sockets | [espnow.h](../addons/espnow/espnow.h) |
| `CYW_NET_BLUETOOTH` | Bluetooth LE with pairing next to the sockets | [bluetooth](../addons/bluetooth) |
| `CYW_FIRMWARE_COMPRESSED` | packs the firmware: less flash, a slower start | [Less flash](#less-flash) |
| `CYW_NET_TIGHT` | our own TCP/IP in place of lwIP. Sockets, HTTP and TLS; not with MQTT, mDNS, HomeKit or ESPHome, and with Bluetooth only together with `CYW_NET_BARE` | [tcpip.md](tcpip.md) |
| `CYW_NET_BARE` | an experiment: our own firmware in place of the vendor's, WPA2 only. It sends with the vendor's power for each rate, and there is no setting for the country, see [Radio limits](own-firmware.md#radio-limits). Not with ESP-NOW, and the access point only together with `CYW_NET_TIGHT`. With `CYW_NET_TIGHT` and `CYW_NET_BLUETOOTH`: [Bluetooth LE next to it](own-firmware.md#bluetooth-next-to-wi-fi), the same calls of [cyw_bt.h](../addons/bluetooth/cyw_bt.h) | [own-firmware.md](own-firmware.md) |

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
| `CYW_NET_TLS_CONNECTIONS` | 1 | at a time, with lwIP only: each further one takes 11 KB of the chip and 12 KB of the Pico. With `CYW_NET_TIGHT` it means nothing: every socket can have TLS, see [the pool](own-firmware.md#the-pool) for what they share |
| `CYW_NET_MDNS_SERVICES` | 3 | at a time |
| `CYW_NET_ESPHOME_CLIENTS` | 3 | at a time |
| `CYW_NET_AP_LEASES` | 16 | addresses that the DHCP server has |
| `CYW_NET_AP_LEASE_S` | 600 | seconds for which it gives an address |
| `ESPHOME_ENTITIES` | 32 | entities of the ESPHome device |
| `ESPHOME_TEXT_BYTES` | 2048 | names and units of all its entities together, and `ESPHOME_TEXT_MAX` + 1 for each text sensor |
| `ESPHOME_TEXT_MAX` | 127 | state of a text sensor and a line of the log, at most 255 |
| `HK_SERVICES`, `HK_CHARACTERISTICS` | 8, 32 | of the HomeKit accessory over Wi-Fi, HomeKit's own included. At most 64 characteristics |
| `HK_TEXT_BYTES` | 384 | all texts of the HomeKit accessory, each with a zero byte |
| `CYW_NET_BLOCKS` | all free memory, or 14 | with `CYW_NET_TIGHT`: blocks of 1600 bytes for all data that waits. With `CYW_NET_BARE` it is the most that are used, and normally not set: the [pool](own-firmware.md#the-pool) takes what the program leaves. With the vendor firmware there are 14 |
| `CYW_NET_TIME_SERVER` | `pool.ntp.org` | the server that the chip asks for the time, until the program names another one with `cyw_net_time_server()` |
| `CYW_NET_TIME_GOOD_MS` | 100 | with `CYW_NET_TIGHT`: the chip asks the time server again before its clock can be wrong by more, see [the time of day](own-firmware.md#the-time-of-day) |

Limits and times that only the code on the Pico uses have their defaults in [http_config.h](../pico/http/http_config.h) and
[mqtt_config.h](../pico/mqtt/mqtt_config.h) (and `HOMEKIT_PORT` in `cyw_homekit.h`). That code is compiled with the program, so the
program changes them itself: `target_compile_definitions(my_project PRIVATE MQTT_INFLIGHT=16)`. The settings of the table are different:
the chip and the Pico must agree on them, so they have to be given to CMake.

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

The build prints what the program needs. A program can have 189 KB, or 169 KB with Bluetooth; `cyw_run()` returns `CYW_E_TOO_BIG` if it does not fit. (The firmware leaves 245 KB free, and 225 KB with Bluetooth: 251076 and 231084 bytes, measured on a Pico W after the start with the program of `tests/net`, before joining. 56 KB of that stay with the firmware. KB are 1024 bytes, as the build prints them.) Examples:

| | KB |
|---|---:|
| sockets only, defaults | 170 |
| 4 sockets | 118 |
| 4 sockets, buffers of 2048 bytes, 6 packets | 77 |
| the same with Bluetooth LE, HTTP, MQTT and ESP-NOW | 139 |

## What stays without power

[cyw_store.h](../pico/store/cyw_store.h) keeps records in the flash of the Pico, one for each kind: the Wi-Fi network (`examples/wifi_setup`), the keys
and pairings of HomeKit, the keys of bonded Bluetooth devices, and kinds of the program's own from 128 on. Link `cyw_store` from
`pico/store/store.cmake`; HomeKit and Bluetooth bring it along.

    cyw_store_wifi_t home = {"name", "password"};
    cyw_store_set(CYW_STORE_WIFI, 1, &home, sizeof home);                         // 1: the version of this record
    if (cyw_store_get(CYW_STORE_WIFI, 1, &home, sizeof home) == sizeof home) ...  // 0: there is none
    cyw_store_set(CYW_STORE_WIFI, 1, NULL, 0);                                    // forgets it, its old copy too

- **One place.** All records are in one sector, 4080 bytes together, which is written to two sectors in turn: the fifth and the fourth
  from the end of the flash (`CYW_STORE_AT`). The last three belong to pico-sdk (keys of BTstack, and one for a workaround on the RP2350).
  HomeKit takes about 1.1 KB of it and the Bluetooth keys up to 1.5 KB.
- **A power cut** at any moment of a write leaves the records as they were before or as they are after: each sector has a number and a
  checksum, and the newer good one counts. The write copies the other records from the old sector, so it needs no memory for them.
- **Versions.** A record has the version that its writer gave it. `cyw_store_get()` with another version finds nothing, and the record stays
  until somebody sets that kind: an older program does not misread what a newer one wrote, and does not lose it by writing other kinds.
- **Wear.** A sector lasts about 100000 erases, so the store lasts 200000 writes. A pairing or a bond is a few writes; HomeKit over
  Bluetooth writes once in 64 changes of a value. Setting what is stored already writes nothing. Not for counters or logs.
- **A write stops the Pico** for the time of an erase, typically 50 ms and at most 400 ms, with interrupts off (`flash_safe_execute()` of
  pico-sdk). A program on the second core must have called `flash_safe_execute_core_init()`, or the write ends with `EPERM`.
- **Nothing is encrypted.** RP2040 and RP2350 as used here have no place for a key that a reader of the flash does not find too. Whoever
  holds the board reads the Wi-Fi password and all keys over USB. Removing a record erases the sector with its old copy.
- **Not in it:** TLS sessions (they are secrets that change with every connection, and a new handshake replaces them) and the TLS roots
  (they are part of the program; changing them in the field is a task in [own-firmware.md](own-firmware.md)). The name of the device and a
  fixed address have a kind, and no example uses them yet.
- **Earlier layouts are not read.** Before, the example for the setup, HomeKit and Bluetooth each wrote sectors of their own, and the
  first two used the same one. A device with such data starts as new: join and pair again. Old Bluetooth keys stay in the last sectors of
  the flash until those are erased, for example with `picotool erase`.

## Less flash

With `-DCYW_FIRMWARE_COMPRESSED=ON`, off by default, the Wi-Fi firmware and the programs for the Wi-Fi CPU are stored packed (LZMA). The chip unpacks them itself before they start, so the Pico needs no RAM for it, with one exception below. `tests/net` takes 258 KB of flash instead of 378 KB; the start of Wi-Fi takes 0.43 s longer, 1.21 s instead of 0.78 s, and the start of a small program 28 ms longer. `cyw_net_start()` takes 1.37 s instead of 0.83 s in all. The free memory in the chip stays the same (all measured on a Pico W). If the packed bytes in flash are damaged, nothing starts and `cyw_run()` returns `CYW_E_DAMAGED`.

A large program with little memory for variables leaves the chip no room to unpack it. The build notices that and lets the Pico unpack it while it loads; it prints `the Pico unpacks it`. An example is TLS when buffers and packets are as small as allowed: 88 KB, packed 58 KB. With a program of 97 KB `cyw_run()` took 0.60 s instead of 0.08 s (measured on a Pico W at 125 MHz), 6 to 8 ms for each KB of the program, so mind a watchdog. Meanwhile it takes 13 KB of the heap, 16 KB where `malloc()` has to enlarge it. Without that memory it returns `CYW_E_NO_MEMORY` if the project defines `PICO_MALLOC_PANIC=0`; by default `malloc()` of pico-sdk panics. Programs that would save less than 4 KB stay as they are.

The build tries many settings of the packer for each image and keeps the smallest result. That takes about a minute for an image that is new; for the others `.cache/pack` in the checkout of cyw43-fun knows the setting ([compression.md](compression.md#built-in-the-best-setting-of-the-encoder-for-each-image)).

Programs for the Bluetooth CPU and the Bluetooth firmware stay as they are. The packed firmware keeps its separate licence.

## Examples

Get a page, with `https://` too if `CYW_NET_TLS` is on:

```c
static char page[4096];
int status = http_get("http://example.com/", page, sizeof page);
printf("%d: %s\n", status, status < 0 ? strerror(errno) : page);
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

### A message in pieces

`send()` copies straight into the memory of the chip, so a message does not have to be put together in the RAM of the Pico first. With `MSG_MORE`
the pieces wait there, and go out as the packets that one buffer would have given:

```c
char head[40];
int n = snprintf(head, sizeof head, "%u bytes\n", (unsigned)sizeof page);
send(fd, head, n, MSG_MORE);
send(fd, page, sizeof page, MSG_MORE);  // from flash
send(fd, "\n", 1, 0);                   // now all of it goes out
```

What waits also goes out with `send(fd, "", 0, 0)`, `shutdown()` and `close()`, but not by itself after a time. Full packets do not wait.
It works with TLS and for the body of an HTTP reply or request too. With UDP it is `EOPNOTSUPP`.

To write only when all of it fits, without `send()` waiting or taking a part:

```c
int low = 600;                           // at most CYW_NET_TX_BYTES / 2
setsockopt(fd, SOL_SOCKET, SO_SNDLOWAT, &low, sizeof low);
struct pollfd p = {.fd = fd, .events = POLLOUT};
if (poll(&p, 1, 1000) == 1 && cyw_room(fd, 600) >= 600)  // also 1 if the connection is over
    send(fd, data, 600, MSG_DONTWAIT);
```

Without `poll()`: `cyw_room(fd, 600)` says how much fits now, and asks the chip for the rest. Ask again later.

The time of day, with `CYW_NET_TIGHT`. The chip asks a time server and keeps the clock, the Pico reads it:

```c
cyw_net_time_server("time.example.com", true);  // optional: first the server that the router names, then this one
struct timespec now;
uint32_t wrong_ms;
while (cyw_net_time(&now, &wrong_ms) && errno == ETIME)  // the first answer takes 50 ms to a few seconds
    sleep_ms(100);
printf("%s, wrong by %lu ms at most\n", ctime(&now.tv_sec), wrong_ms);
```

Ping a host, with `CYW_NET_TIGHT`. The chip sends the ping and measures the time itself, so the bus and the Pico are not in it:

```c
cyw_net_info_t info;
uint32_t us;
cyw_net_info(&info);
if (cyw_ping(info.gateway, 1000, &us) == 0)  // the address in network byte order, at most 1000 ms
    printf("the router answers after %lu us\n", (unsigned long)us);
else
    printf("%s\n", errno == ETIMEDOUT ? "no answer" : strerror(errno));  // EHOSTUNREACH: nobody has this address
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

## The Pico sleeps while it waits

With our own firmware (`CYW_NET_BARE` and `CYW_NET_TIGHT`) a call that waits lets the processor of the Pico sleep: `cyw_poll()`,
`recv()`, `accept()`, `connect()`, `send()` without room, joining, and the calls of HTTP and MQTT. It wakes when the chip signals
that something has changed, when its time limit ends, and once a second to ask if the chip still runs. Measured on a Pico W: asleep for
99.6 % of a wait and for 99.7 % of joining, with 15 wake-ups a second; before, 98 % with 305 wake-ups and as many transfers on
the bus, and joining did not sleep at all ([tcpip.md](tcpip.md#sleeping)). With the vendor firmware calls still ask again and again.

A program with a loop of its own can do the same:

```c
static volatile bool ready;
static void on_ready(void *context) {  // in an interrupt
    ready = true;
}

cyw_net_on_ready(on_ready, NULL);
for (;;) {
    ready = false;
    while (cyw_poll(sockets, count, 0) > 0)
        work();
    uint64_t second = time_us_64() + 1000000;
    while (!ready && !cyw_idle_until(second)) {
    }
}
```

`cyw_idle_until()` sleeps until an interrupt of this core has called `__sev()`, as the one behind `on_ready` does, or until the
time. An interrupt of your own that sets a flag for the loop has to call `__sev()` too. `cyw_activity()` tells how long
the Pico has slept this way, how often it woke, and how many transfers went over the bus ([host.h](../include/cyw/host.h)).

With the vendor firmware or lwIP the chip cannot signal yet, and a call that waits asks over the bus again and again.

What is not in our hands: `getchar_timeout_us()` of pico-sdk never sleeps. `tests/net/main.c` shows a loop that waits for
input over USB and sleeps: 14 wake-ups a second in all.

### More to save

By the datasheet of the RP2040 (tables 656 to 658; it gives no number for a processor that runs against one that sleeps). Currents are
those of the 1.1 V supply, which come from 3.3 V one to one. Only the first row is part of this library; nothing is on by itself.
The RP2040 takes clocks away only while both processors sleep, so a second core that runs keeps them all on.
On a Pico 2 W the calls sleep in the same way. `cyw_idle_clocks()` is not there: the RP2350 has other clocks, and a program that
uses it does not link.

| | saves | costs |
|---|---|---|
| **no clock for unused parts while asleep**: `cyw_idle_clocks(0, 0)`, Pico W only | 89.5 uA for each MHz, 11.2 mA at 125 MHz, about 37 mW (calculated from table 656: flash 37.6, both PIO 24.8, PWM 5.0, I2C 7.7, UART 7.2, SPI 3.5, DMA 2.6, RTC 1.1). Not measured | these parts stand still while both processors sleep: a PWM output, a UART that receives, a PIO program of yours. Give their bits to keep them. Memory, pins, timer, watchdog and USB always go on. On a board `wake`, `idle`, `on_ready` and `latency` pass with it (`idle_clocks` of `tests/net.py`), 99.6 % asleep as without. A trial that also stopped the busses, the memory and the clock sources ended in the watchdog |
| a slower system clock for the whole program: `set_sys_clock_khz()` before `cyw_net_start()` | each peripheral takes current by the MHz, 117 uA for all of them: 7.6 mA less at 60 MHz than at 125, and the processor takes less too | the program is slower. The bus to the chip is 30 MHz at 60 MHz, 41.7 at 125. USB needs more than 52.8 MHz (erratum E16). Not tried on a board |
| a slower clock only while asleep | as above, down to 12 MHz from the crystal with both PLLs off: 0.39 mA in all for the example `hello_sleep` | no USB. Not built: a UART and other parts of the program would change their speed in the middle |
| no USB | 1.3 mA for the controller, 0.2 to 1.4 mA for its pins | no USB serial port. Nothing to build: a program that does not switch it on has none. pico-sdk keeps the PLL for USB on all the same |
| the regulator of the board | nothing more: its pin is the chip's `CYW_SMPS_MODE`, and low, as after the start, is the mode that saves | |
| dormant: all clocks off, the signal of the chip as the pin that wakes | 0.18 mA for the whole RP2040, 0.8 mA at 5 V for a Pico without its Wi-Fi chip | no timer runs, so no time limit and no look after the chip; USB ends; more than 1 ms to wake, for the crystal, and the PLLs after it. Not built |

## When something goes wrong

- `cyw_net_join()` tells the reason with `errno`: `EACCES` is a wrong password, `ENOENT` means that there is no such network. With `CYW_NET_BARE`, `EOPNOTSUPP` means
  that it is there, but not in a way that the board takes: see [WPA3](#wpa3).
- After a loss the board gets back into the network on its own. Connections can end with an error meanwhile; make new ones.
- Most calls wait for as long as it takes. `SO_RCVTIMEO` and `SO_SNDTIMEO` set a limit.
- `EIO` means that the program in the chip has stopped or does not answer. `cyw_print_log()` tells more.

[protocols.md](protocols.md) explains how it works inside, and what was measured.

## WPA3

With our own firmware (`CYW_NET_BARE`) `cyw_net_join()` needs nothing more for a network with WPA3:

```c
if (cyw_net_join("My network", "secret password", 30000))
    printf("%s\n", errno == EOPNOTSUPP ? "the network wants something else" : strerror(errno));
```

- A network that offers WPA2 and WPA3 is joined with WPA3. After that the board does not take WPA2 from a network of this name until it starts again.
- 64 hexadecimal digits in place of the password are the finished key of WPA2. Then WPA3 is not used, and a network with only WPA3 gives `EOPNOTSUPP`. So they
  are also the way to stay with WPA2 on purpose.
- The chip needs the password for each new join and keeps it in its RAM until `cyw_net_leave()` or the next `cyw_net_join()`.

With the vendor firmware it is WPA2 only. How it works: [own-firmware.md](own-firmware.md#wpa3).

## All calls

Every public function, one line each. The headers have the details and all errors. Unless a line says otherwise, a call returns 0 or more, or -1 with `errno`.

Network, from [cyw_net.h](../pico/sockets/cyw_net.h):

| call | what it does |
|---|---|
| `cyw_net_start()` | starts the chip and the stack. Returns 0 or an error of `cyw_err_t`, whose text `cyw_strerror()` has |
| `cyw_net_join()` | joins a network and waits for an address from DHCP, until the time is over. `EACCES` = wrong password, `ENOENT` = no such network, `ETIMEDOUT`. With `CYW_NET_BARE` [WPA3](#wpa3) too, and `EOPNOTSUPP` |
| `cyw_net_leave()` | leaves the network |
| `cyw_net_info()` | fills a `cyw_net_info_t`: address, mask, gateway, DNS server, MAC, and `up` if joined with an address |
| `cyw_net_static()` | a fixed address in place of DHCP, in network byte order; `ip` 0 = DHCP again. Before `cyw_net_join()`, or later: then it takes effect at once |
| `cyw_net_led()` | switches the LED of the board, which is a pin of the Wi-Fi chip. After `cyw_net_start()`, also with `CYW_NET_BARE` |
| `cyw_net_on_ready()` | has a function called from an interrupt when a `cyw_poll()` that returned 0 may have changed. Only with `CYW_NET_TIGHT` and `CYW_NET_BARE`, else `EOPNOTSUPP` |
| `cyw_net_time()` | the time since 1970 as a `struct timespec`, and by how many ms it can be wrong at most. `ETIME` = the chip does not know it yet. Only with `CYW_NET_TIGHT` |
| `cyw_clock_gettime()`, `cyw_time()` | the same with the arguments of `clock_gettime(CLOCK_REALTIME, ...)` and `time()` |
| `cyw_net_time_server()` | the time server, a name or an address, at run time; `NULL` = `CYW_NET_TIME_SERVER` again. Its second argument: first ask the server that DHCP names. `EINVAL` = no name |
| `cyw_ping()` | pings an address (network byte order) and gives the time until the answer in microseconds, measured in the chip. `ETIMEDOUT` = no answer within the limit, `EHOSTUNREACH` = nobody in the network has the address, or the router is gone. One at a time. Only with `CYW_NET_TIGHT` |
| `cyw_resolve()` | IPv4 address of a name, in network byte order; names with `.local` are asked from the devices in the network. `ENOENT` = no such name, `ETIMEDOUT` = no answer |
| `inet_pton()` | an address as text to 4 bytes. Returns 1, or 0 if the text is no address; `AF_INET` only |
| `inet_ntop()` | 4 bytes to an address as text. Returns the text, or `NULL` if the buffer has less than `INET_ADDRSTRLEN` bytes |
| `htons()`, `ntohs()`, `htonl()`, `ntohl()` | between the byte order of the Pico and that of the network |

Sockets, from the same header. Each has the POSIX name too, unless `CYW_NET_NO_POSIX_NAMES` is defined:

| call | what it does |
|---|---|
| `cyw_socket()`, `socket()` | a new socket: `AF_INET` with `SOCK_STREAM` or `SOCK_DGRAM`. `ENFILE` = all `CYW_NET_SOCKETS` are in use |
| `cyw_bind()`, `bind()` | gives the socket a local address and port |
| `cyw_listen()`, `listen()` | waits for TCP connections. Each connection needs a socket, also before `accept()` |
| `cyw_accept()`, `accept()` | the next connection, as a new file descriptor |
| `cyw_connect()`, `connect()` | connects to an address. `EINPROGRESS` = not done within `SO_SNDTIMEO`; it goes on: `cyw_poll()` for `POLLOUT`, then `SO_ERROR` |
| `cyw_send()`, `send()` | sends bytes. Returns their number. `MSG_DONTWAIT` = only what fits now, `MSG_MORE` = more follows, see [A message in pieces](#a-message-in-pieces) |
| `cyw_room()` | how many bytes `send()` takes now without waiting; asks the chip for more if that is less than wanted. TCP only |
| `cyw_recv()`, `recv()` | receives bytes. Returns their number, 0 = the other side has ended |
| `cyw_sendto()`, `sendto()` | sends a datagram to an address. `EMSGSIZE` = over 1472 bytes |
| `cyw_recvfrom()`, `recvfrom()` | receives a datagram and tells where it came from |
| `cyw_shutdown()`, `shutdown()` | ends one or both directions: `SHUT_RD`, `SHUT_WR`, `SHUT_RDWR` |
| `cyw_closesocket()`, `close()` | ends a socket. `close()` is a macro, as the C library has one of its own |
| `cyw_setsockopt()`, `setsockopt()` | sets an option: `SO_REUSEADDR`, `SO_KEEPALIVE`, `SO_BROADCAST`, `TCP_NODELAY`, `TLS_HOSTNAME`, `SO_SNDLOWAT`, and `SO_SNDTIMEO` and `SO_RCVTIMEO` with a `struct timeval` |
| `cyw_getsockopt()`, `getsockopt()` | reads an option, for example `SO_ERROR` |
| `cyw_getsockname()`, `getsockname()` | the local address and port of a socket |
| `cyw_getpeername()`, `getpeername()` | the address and port of the other side |
| `cyw_nonblock()` | calls on this socket do not wait any more; in place of `fcntl()` with `O_NONBLOCK` |
| `cyw_poll()`, `poll()` | waits until one of several sockets is ready: `POLLIN`, `POLLOUT`, `POLLERR`, `POLLHUP`, `POLLNVAL` |

HTTP, from [cyw_http.h](../pico/http/cyw_http.h), with `CYW_NET_HTTP`:

| call | what it does |
|---|---|
| `http_open()` | starts a request to a URL and returns its file descriptor; a body follows with `cyw_send()`. `EINVAL` = malformed method, URL or headers |
| `http_open_verify()` | the same for `https://`, and the program decides about the server, see `cyw_tls_on_verify()` |
| `http_status()` | waits for the reply and returns its status, for example 200. Then `cyw_recv()` gives the body. Redirects are not followed |
| `http_listen()` | a server on a port. Returns its file descriptor |
| `http_accept()` | waits for the next request and returns a file descriptor for it; `cyw_recv()` gives its body |
| `http_reply()` | starts the reply with status, type, length and more headers. Then `cyw_send()` its body and `cyw_closesocket()` |
| `http_header()` | value of a header of a request or reply, or `NULL`. The case of the name does not matter |
| `http_form_value()` | a value of a query or of a form, decoded. Returns its length; `ENOENT` = there is none |
| `http_recv_all()` | the whole body with a zero byte after it. Returns its length; `EMSGSIZE` = it does not fit |
| `http_get()` | gets a page with a zero byte after it. Returns the status |
| `http_reply_text()` | a whole reply with a text as its body |
| `http_serve()` | waits for a request and calls its handler from a table of routes. Answers itself with 404 and 405 |

MQTT, from [cyw_mqtt.h](../pico/mqtt/cyw_mqtt.h), with `CYW_NET_MQTT`:

| call | what it does |
|---|---|
| `mqtt_open()` | connects to a broker and waits until it has accepted. Returns a file descriptor. `EACCES` = the broker refuses user or password |
| `mqtt_reconnect()` | after a failure: connects again with the same options. Returns 1 if the broker still has the subscriptions, 0 if they are needed again |
| `mqtt_publish()` | sends a message with QoS 0 or 1; waits for room in the send buffer. `EMSGSIZE` = topic and data are too long |
| `mqtt_flush()` | waits until the broker has everything that was published. With `cyw_nonblock()` `EAGAIN` until then |
| `mqtt_receive()` | waits for a message and returns the length of its data. `EMSGSIZE` = it was too long and is dropped |
| `mqtt_subscribe()` | subscribes to a filter and waits for the answer. Returns the QoS that the broker grants, 0 or 1 |
| `mqtt_unsubscribe()` | ends a subscription and waits for the answer |

TLS, from [cyw_tls.h](../pico/tls/cyw_tls.h), with `CYW_NET_TLS`. A socket uses TLS after `cyw_setsockopt()` with `SOL_TLS` and `TLS_HOSTNAME`, before `cyw_connect()`:

| call | what it does |
|---|---|
| `cyw_tls_roots()` | trusts the roots of a table and no others, for connections from now on. No return value |
| `cyw_tls_on_verify()` | the program decides about the server of one connection. After `TLS_HOSTNAME` and before `cyw_connect()`, else `EINVAL` |
| `cyw_tls_time()` | tells the chip the Unix time, for networks without a time server. `EINVAL` = before 2026 |

The store in the flash, from [cyw_store.h](../pico/store/cyw_store.h), see [What stays without power](#what-stays-without-power):

| call | what it does |
|---|---|
| `cyw_store_get()` | the record of a kind with a version: its bytes, 0 = none. `EMSGSIZE` = longer than the buffer |
| `cyw_store_set()` | replaces the record of a kind, 0 bytes = removes it. Returns when it is safe. `ENOSPC` = more than 4080 bytes in all, `EPERM` and `EBUSY` = the other core did not stop, `EIO` = the flash did not take it |
| `cyw_store_erase()` | erases all records of all kinds |

Random numbers, from [cyw_random.h](../pico/random/cyw_random.h):

| call | what it does |
|---|---|
| `cyw_random()` | 32 random bytes for keys. False = the oscillator of the Pico does not work as it should |

Access point, from [cyw_ap.h](../addons/ap/cyw_ap.h), with `CYW_NET_AP`:

| call | what it does |
|---|---|
| `cyw_net_ap()` | opens a network with WPA2, or an open one without a password. Calling it again starts it anew. `EINVAL` = a wrong argument |
| `cyw_net_ap_stop()` | closes it, which also ends the connections with its devices |
| `cyw_net_ap_address()` | address and mask of the board from the next `cyw_net_ap()` on; without this call 192.168.4.1 and 255.255.255.0. No return value |
| `cyw_net_ap_portal()` | for a login page: from the next `cyw_net_ap()` on the board is gateway and DNS server and answers every name with its own address. No return value |
| `cyw_net_ap_stations()` | who is there now, with MAC and address. Returns their number |

    cyw_net_start();
    if (cyw_net_ap("My lamp", "secret password", 6))  // channel 6, http://192.168.4.1/
        printf("no access point: %s\n", strerror(errno));

What is different with our own firmware (`CYW_NET_BARE` and `CYW_NET_TIGHT`):

| | vendor firmware | our own |
|---|---|---|
| stations | as many as the firmware lets in | 4, a fifth one is refused |
| in another network at the same time | yes, on its channel | no: `cyw_net_ap()` and `cyw_net_join()` fail with `EBUSY` while the other is in use, until `cyw_net_leave()` or `cyw_net_ap_stop()` |
| MAC of the access point | one of its own | that of `cyw_net_info()` |
| `cyw_net_info()` | tells of the other network | has the address of the access point, and `up` stays 0 |
| `cyw_net_ap_stop()` | at once | 0.3 s, as it says goodbye |

mDNS, from [cyw_mdns.h](../addons/mdns/cyw_mdns.h), with `CYW_NET_MDNS`:

| call | what it does |
|---|---|
| `mdns_host()` | the name of the device, without `.local`. Call it again for another name. `EINVAL` = a name that is not allowed |
| `mdns_host_name()` | the name in use, which can have a number added. `EAGAIN` = not known yet |
| `mdns_add()` | makes a service known, with a name, a type such as `_http._tcp`, a port and texts `key=value`. Returns its number. `ENFILE` = there are `CYW_NET_MDNS_SERVICES` already |
| `mdns_change()` | new texts for a service, in place of all old ones |
| `mdns_remove()` | ends a service |

ESP-NOW, from [espnow.h](../addons/espnow/espnow.h), with `CYW_NET_ESPNOW`. These return their own codes and do not set `errno`:

| call | what it does |
|---|---|
| `espnow_start()` | without a network listens on the given channel, in a network on that of the network, and switches power saving off. Returns the channel |
| `espnow_send()` | sends up to 250 bytes and waits for the acknowledgement. Returns `ESPNOW_OK`, `ESPNOW_NO_ACK`, `ESPNOW_TIMEOUT` or `ESPNOW_BAD` |
| `espnow_receive()` | the next message that has come, with sender and signal strength. False = none |

ESPHome, from [cyw_esphome.h](../addons/esphome/cyw_esphome.h), with `CYW_NET_ESPHOME`:

| call | what it does |
|---|---|
| `esphome_open()` | starts the device with its table of entities. Returns a file descriptor. `EADDRINUSE` = there is a device already |
| `esphome_publish()` | the state of a sensor or number, or of a binary sensor or switch with 0 = off. `EINVAL` = the entity has another kind of state |
| `esphome_publish_text()` | the state of a text sensor. `EMSGSIZE` = over `ESPHOME_TEXT_MAX` |
| `esphome_publish_light()` | the state of a light, an `esphome_state_t` |
| `esphome_receive()` | waits for the next command. Nothing changes by itself: do it, then publish the new state |
| `esphome_light_apply()` | applies a command to the state of a light, which gives the state to show and to publish. No return value |
| `esphome_clients()` | how many clients want the states now |
| `esphome_time()` | seconds since 1970, from Home Assistant. `EAGAIN` = not known yet |
| `esphome_log()` | a line for clients that show the log; lost if there is none. `EMSGSIZE` = over `ESPHOME_TEXT_MAX` |

HomeKit, from [cyw_homekit.h](../addons/homekit/cyw_homekit.h), with `CYW_NET_HOMEKIT` or `CYW_BT_HOMEKIT`:

| call | what it does |
|---|---|
| `homekit_open()` | starts the accessory and returns a file descriptor. `EBUSY` = there is one already |
| `homekit_read()` | waits for the next event: a changed value, identify, or paired. Also saves changed pairings, so call it again and again |
| `homekit_set()` | the value has changed here: tells all phones that want to know. `EINVAL` = no such characteristic, or the value is not allowed |
| `homekit_set_float()` | the same for a value with a fraction |
| `homekit_paired()` | 1 = the accessory is paired, 0 = not |
| `homekit_forget()` | forgets all pairings and becomes a new device. Only before `homekit_open()` |

Bluetooth, from [cyw_bt.h](../addons/bluetooth/cyw_bt.h), with `CYW_NET_BLUETOOTH`, or alone as the [README](../addons/bluetooth/README.md) tells:

| call | what it does |
|---|---|
| `cyw_bt_start()` | starts the chip, if `cyw_net_start()` has not, and the Bluetooth firmware. Returns 0 or an error of `cyw_err_t` |
| `cyw_bt_address()` | the Bluetooth address of the board, 6 bytes in the order of its text |
| `cyw_bt_advertise()` | LE: advertises with the name and the first service of the GATT server, or stops that |
| `cyw_bt_discoverable()` | classic: others can find the board and connect, or not |
| `cyw_bt_events()` | a file descriptor; every `recv()` gives one `cyw_bt_event_t`: connected, disconnected, a passkey to show, compare or enter, paired, encrypted |
| `cyw_bt_confirm()` | the answer to `CYW_BT_COMPARE`: both devices show the same passkey, or not |
| `cyw_bt_passkey()` | the answer to `CYW_BT_ENTER`: the passkey that the other device shows. `EINVAL` = over 999999 |
| `cyw_bt_pair()` | asks the other side to pair, or to encrypt if it is bonded |
| `cyw_bt_disconnect()` | ends a connection |
| `cyw_bt_forget_bonds()` | forgets the keys of all bonded devices |
| `cyw_gatt_serve()` | defines all characteristics of the GATT server, once; each gets a file descriptor for `send()` and `recv()`. `ENOMEM` = they need more than `CYW_BT_GATT_BYTES` |

The rest of that header is not for programs: `cyw_bt_socket()`, `cyw_bt_bind()`, `cyw_bt_listen()`, `cyw_bt_accept()`, `cyw_bt_send()`, `cyw_bt_recv()`, `cyw_bt_close()`, `cyw_bt_getsockname()`, `cyw_bt_getpeername()`, `cyw_bt_nonblock()`, `cyw_bt_setsockopt()` and `cyw_bt_ready()` are what the calls of `cyw_net.h` use for descriptors from `CYW_BT_FD` on.
