// SPDX-License-Identifier: MIT
// Bluetooth LE and classic Bluetooth whose host stack (BTstack) runs in the Wi-Fi chip, next to its
// firmware. The Pico has no Bluetooth stack: it moves bytes to and from ring buffers in the chip, and
// passes the keys of bonded devices to the program, which keeps them where it likes: cyw_bt_bonds_t.
//
// Everything is a file descriptor for the calls of cyw_net.h: socket(), bind(), listen(), accept(),
// send(), recv(), poll(), close(), cyw_nonblock(), setsockopt() with SO_RCVTIMEO and SO_SNDTIMEO.
// Functions return -1 and set errno on failure. Call them from one core and not from interrupts.
// Nothing runs in the background on the Pico: new keys go to the program during recv() and poll(), for as
// long as its save() takes. See bluetooth.cmake.
#pragma once
#include "../../pico/sockets/cyw_net.h"
#include "cyw_bt_bonds.h"
#ifdef __cplusplus
extern "C" {
#endif

// ---- Start --------------------------------------------------------------------------------------

enum {  // what the device has for pairing
    CYW_BT_NO_INPUT_OUTPUT,  // pairs without a passkey, which does not stop a man in the middle
    CYW_BT_DISPLAY,
    CYW_BT_DISPLAY_YES_NO,
    CYW_BT_KEYBOARD,
};

typedef struct {
    const char *name;  // up to 29 characters
    uint8_t io;
    bool need_passkey;   // refuse pairing that does not stop a man in the middle, and for LE everything
                         // before Secure Connections
    bool classic;        // also classic Bluetooth, for RFCOMM. Needs the option CYW_BT_CLASSIC
    uint32_t class_of_device;
    const cyw_bt_bonds_t *bonds;  // NULL = bonded devices are forgotten when the board restarts
} cyw_bt_config_t;

// Starts the chip and its programs, if cyw_net_start() has not, and the Bluetooth firmware. 0, or an
// error of cyw_err_t. CYW_E_RANGE: name too long, or something without its option
int cyw_bt_start(const cyw_bt_config_t *config);
int cyw_bt_address(uint8_t address[6]);  // address[0] is the first byte of the text
// LE: with the name and the first service of the GATT server. Goes on after a connection ends
int cyw_bt_advertise(bool on);
int cyw_bt_discoverable(bool on);  // classic: others can find and connect

// ---- Connections and pairing --------------------------------------------------------------------
// Without the option CYW_BT_BONDING nobody can pair: that is for a GATT server in clear text, or with
// encryption of its own such as HomeKit.
// After a failed pairing the chip ends the connection, so that the other side can try again. After
// three in a row it refuses for 60 s: CYW_BT_PAIRED with error 9. Bonded devices can still connect.

enum {
    CYW_BT_CONNECTED = 1,
    CYW_BT_DISCONNECTED,  // error: HCI reason
    CYW_BT_SHOW,          // show the passkey; the user types it in on the other device
    CYW_BT_COMPARE,       // ask whether both devices show this passkey, then cyw_bt_confirm()
    CYW_BT_ENTER,         // ask for the passkey on the other device, then cyw_bt_passkey()
    CYW_BT_PAIRED,        // error 0: bonded, the keys are kept. Else the code of SMP or HCI
    CYW_BT_ENCRYPTED,     // a bonded device is back and the connection is encrypted. error 0 = yes
};

typedef struct {
    uint8_t type;
    uint8_t link;  // names the connection in the functions below, until CYW_BT_DISCONNECTED
    uint8_t classic, error;
    uint8_t address[6], address_type;  // 0 = public, 1 = random
    uint8_t authenticated;             // CYW_BT_PAIRED: a passkey was compared or entered
    uint32_t passkey;                  // print it with %06lu
} cyw_bt_event_t;

// A file descriptor; every recv() gives one cyw_bt_event_t
int cyw_bt_events(void);
int cyw_bt_confirm(uint8_t link, bool same);
int cyw_bt_passkey(uint8_t link, uint32_t passkey);
int cyw_bt_pair(uint8_t link);  // asks the other side to pair, or to encrypt if it is bonded
int cyw_bt_disconnect(uint8_t link);
int cyw_bt_forget_bonds(void);  // of all devices

// ---- RFCOMM -------------------------------------------------------------------------------------
// A serial port over classic Bluetooth: socket(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_RFCOMM), then
// bind(), listen() and accept() as with TCP. listen() also makes it known as "Serial Port". The
// connection is always encrypted, so the other side has to pair.

enum { AF_BLUETOOTH = 31 };
enum { BTPROTO_RFCOMM = 3 };
typedef struct { uint8_t b[6]; } bdaddr_t;  // b[0] is the last byte of the text, as in BlueZ
struct sockaddr_rc {
    sa_family_t rc_family;
    bdaddr_t rc_bdaddr;  // ignored by bind()
    uint8_t rc_channel;  // 1 to 30, 0 = any free one
};

// ---- GATT server --------------------------------------------------------------------------------

enum {
    CYW_GATT_READ = 1,
    CYW_GATT_WRITE = 2,
    CYW_GATT_WRITE_NO_RESPONSE = 4,
    CYW_GATT_NOTIFY = 8,
    CYW_GATT_INDICATE = 16,
    CYW_GATT_ENCRYPTED = 32,      // only for paired devices
    CYW_GATT_AUTHENTICATED = 64,  // only for devices paired with a passkey
};

typedef struct {
    const char *service, *uuid;  // "180f" or "6e400001-b5a3-f393-e0a9-e50e24dcca9e". Entries of a
                                 // service follow each other
    uint16_t flags;
    uint16_t size;   // longest value, up to 512 bytes
    uint16_t queue;  // bytes in the chip for waiting written values, and for waiting notifications.
                     // Every value takes 4 more. 0 = one value
} cyw_gatt_t;

// Defines all characteristics, once. errno ENOMEM: they need more than CYW_BT_GATT_BYTES, see
// cyw_bt_types.h. Each gets a file descriptor:
//   send() sets the value, which the chip gives to everyone who reads it, and sends it to those who
//          subscribed to notifications or indications. Every send() is one value.
//   recv() returns the next value that the other side has written, one each time. If the queue is
//          full, the other side gets an error; what it writes without response is lost.
int cyw_gatt_serve(const cyw_gatt_t *table, uint32_t count, int fds[]);

// ---- For the functions of cyw_net.h -------------------------------------------------------------
// Descriptors from CYW_BT_FD on belong here. The same as the functions without bt_.

enum { CYW_BT_FD = 64 };
int cyw_bt_socket(int type, int protocol);
int cyw_bt_bind(int fd, const struct sockaddr *address, socklen_t bytes);
int cyw_bt_listen(int fd, int backlog);
int cyw_bt_accept(int fd, struct sockaddr *address, socklen_t *bytes);
int cyw_bt_send(int fd, const void *data, size_t bytes, int flags);
int cyw_bt_recv(int fd, void *data, size_t bytes, int flags);
int cyw_bt_close(int fd);
int cyw_bt_getsockname(int fd, struct sockaddr *address, socklen_t *bytes);
int cyw_bt_getpeername(int fd, struct sockaddr *address, socklen_t *bytes);
int cyw_bt_nonblock(int fd, bool on);
int cyw_bt_setsockopt(int fd, int level, int option, const void *value, socklen_t bytes);
short cyw_bt_ready(int fd);  // the events of poll()
#ifdef __cplusplus
}
#endif
