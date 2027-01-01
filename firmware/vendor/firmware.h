// Addresses in the two Wi-Fi firmwares of pico-sdk, without and with Bluetooth, found by reverse
// engineering. What is here holds for both. The rest differs, tools/wifi_firmware.py has it next to
// the fingerprints; the loader writes it into its mailbox, so programs fit both.
#pragma once
#include <stdint.h>

#define FW_LOADER      0x1a00u  // the loader and its mailbox replace an unused debug print function
#define FW_MAILBOX     0x1b40u
#define FW_LOADER_ON   0x1d1e10adu
#define FW_MHZ         82  // measured 81.6

enum { FW_CALL = 1, FW_MALLOC, FW_FREE };

typedef struct {
    uint32_t magic, seq, done, what, arg, result;
    uint32_t free_list;  // address of the heap's first free block { bytes, next }
    uint32_t to_host;    // address of fw_to_host_t, called for every received packet
    uint32_t wl;         // address of a pointer: [1] -> its word 5 = heap, [2] = wlc
} fw_mailbox_t;
#define FW_BOX ((volatile fw_mailbox_t *)FW_MAILBOX)

#define FW_FUNCTION(type, address, ...) ((type (*)(__VA_ARGS__))((address) | 1))
#define fw_malloc                  FW_FUNCTION(void *, 0x80c0d8, uint32_t)
#define fw_free                    FW_FUNCTION(void, 0x80c0fc, uint32_t)
#define fw_packet_new              FW_FUNCTION(fw_packet_t *, 0x8928fc, uint32_t, uint32_t)  // (heap, bytes)
#define fw_packet_free             FW_FUNCTION(void, 0x80c034, fw_packet_t *)
#define fw_packet_send             FW_FUNCTION(int, 0x83130c, uint32_t, fw_packet_t *, uint32_t)  // (wlc, packet, interface)

typedef struct {
    uint32_t unknown[2];
    uint8_t *data;
    uint16_t bytes;
} fw_packet_t;

typedef int (*fw_to_host_t)(void *from, void *to, fw_packet_t *packet);
#define FW_TO_HOST      (*(fw_to_host_t volatile *)FW_BOX->to_host)
#define FW_TO_HOST_ROM  0x80f6e1u
#define FW_WL           (*(uint32_t *volatile *)FW_BOX->wl)
#define FW_BUS_HEADER   4  // bytes before the Ethernet frame of a received packet
#define FW_STATION      FW_WL[4]  // `from` of fw_to_host_t for packets of the station; the access point has another

// For fw_packet_send(): the object of an interface, 0 = there is none. 0 itself also stands for the station
static inline uint32_t fw_interface(uint32_t wlc, uint32_t number) {
    const uint32_t *settings = ((const uint32_t *const *)((uint32_t *)wlc)[0x264 / 4])[number];
    return settings ? settings[3] : 0;
}
