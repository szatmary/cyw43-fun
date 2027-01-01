// For tests/rekey.py, part of the program in the chip with CYW_NET_REKEY: lets the access point of the vendor firmware
// renew its keys. Its WPA2 authenticator, in the ROM, has a timer for the group key and can repeat a handshake, but the
// firmware has no command for either: it sets the time between two renewals to 0 = never, and then forgets its state with
// a device after the handshake. The addresses were found by reverse engineering and hold for both firmwares, see
// firmware/vendor/firmware.h.
#include <stddef.h>
#include "cyw_chip.h"
#include "firmware.h"
#include "lwip/sys.h"
#include "lwip/timeouts.h"
#include "rekey_types.h"

#define renew_group  FW_FUNCTION(void, 0x84b808, uint32_t *)             // new group key, and message 1 to every device
#define use_group    FW_FUNCTION(int, 0x84bab0, uint32_t *)              // sends with the new group key from now on
#define send_again   FW_FUNCTION(void, 0x84bc9c, uint32_t *)             // the last message to this device
#define first_device FW_FUNCTION(void, 0x880f50, uint32_t, void *, int)  // (devices, place, 0 = on all bands)
#define next_device  FW_FUNCTION(uint32_t *, 0x880f7c, uint32_t, void *)

enum { ACCESS_POINT = 1, PAIR_MESSAGE_1 = 11, DONE = 16 };  // interface; states of the handshake with a device
enum { AUTHORIZED = 0x10, DAY_MS = 24 * 3600 * 1000, LATE_MS = 4500, ROUND_MS = 10 };

CYW_SHARED(rekey_count_t, rekey_count);
static uint32_t period, wanted, started, running;  // ms, REKEY_..., when, REKEY_...

static uint32_t *authenticator(void) {
    uint32_t *settings = ((uint32_t **)((uint32_t *)FW_WL[2])[0x264 / 4])[ACCESS_POINT];
    return settings ? (uint32_t *)settings[5] : NULL;
}

typedef struct {
    uint32_t *a, devices, place[3], *device;
} walk_t;

static walk_t walk(uint32_t *a) {
    walk_t w = {a, ((uint32_t *)a[0])[0x124 / 4]};
    first_device(w.devices, w.place, 0);
    return w;
}

// State of the handshake with the next device that has its keys, NULL = there is no other
static uint32_t *next_handshake(walk_t *w) {
    while ((w->device = next_device(w->devices, w->place))) {
        uint32_t *state = *(uint32_t **)((uint8_t *)w->device + ((uint32_t *)w->a[2])[1]);
        if (w->device[4] == w->a[1] && w->device[9] & AUTHORIZED && state && state[1])
            return (uint32_t *)state[1];
    }
    return NULL;
}

static void begin(uint32_t what) {
    uint32_t *a = authenticator(), *handshake;
    if (!a)
        return;
    for (walk_t w = walk(a); (handshake = next_handshake(&w));) {
        ((uint8_t *)handshake)[0xcd] = 0;  // how often a message was sent again, 3 times at most
        if (what == REKEY_PAIR) {
            handshake[0] = PAIR_MESSAGE_1;
            send_again(w.device);
        }
    }
    if (what == REKEY_GROUP)
        renew_group(a);
    started = sys_now();
    running = what;
}

static void look(void) {
    uint32_t *a = authenticator(), *handshake, all = 0, done = 0;
    if (!a)
        return;
    for (walk_t w = walk(a); (handshake = next_handshake(&w)); all++)
        done += handshake[0] == DONE;
    bool late = sys_now() - started > LATE_MS;
    if (done < all && !late)
        return;
    if (running == REKEY_GROUP && all) {
        use_group(a);  // the timer of the firmware leaves this out, so it would go on sending with the old key
        rekey_count.index = ((uint8_t *)a)[0x7a];
        rekey_count.group++;
    } else if (all) {
        rekey_count.pair++;
    }
    rekey_count.devices = all;
    rekey_count.unanswered += all - done;
    running = 0;
}

static void on_time(void *arg) {
    static uint32_t last;
    uint32_t was = cyw_lock();  // the firmware works in interrupts
    if (running) {
        look();
    } else if (period && sys_now() - last >= period) {
        last = sys_now();
        begin(wanted);
    }
    cyw_unlock(was);
    sys_timeout(ROUND_MS, on_time, NULL);
}

// With a time between renewals the firmware keeps what it needs for them. Has to come before the first device joins
CYW_CALL(bool, rekey_prepare) {
    uint32_t was = cyw_lock(), *a = authenticator();
    if (a)
        a[0x10c / 4] = DAY_MS;
    cyw_unlock(was);
    sys_untimeout(on_time, NULL);
    on_time(NULL);
    return a;
}

CYW_CALL(bool, rekey_once, uint32_t what) {
    uint32_t was = cyw_lock();
    bool good = !running;
    if (good)
        begin(what);
    cyw_unlock(was);
    return good;
}

// 0 ms = no more
CYW_CALL(void, rekey_every, uint32_t ms, uint32_t what) {
    period = ms;
    wanted = what;
}
