// Hardware CCMP (WPA2 AES) encryption and decryption in the MAC, performed while a Wi-Fi frame is
// received or transmitted. It takes no CPU time and works at 96 MHz.
//
// Frames have a header of 24 bytes, or of 26 with a traffic class (QoS), but no fourth address,
// followed by the 8-byte CCMP header with the packet number and key ID. The MAC reads the packet
// number from there, but neither detects replays nor increments it. Never send two frames with the
// same packet number and key.
//
// Receiving requires cyw_rx.h, and cyw_ccmp_go_on() must be called before the end of the frame.
//
//     ... a frame for this device, its first 24 bytes are in shared memory
//     cyw_ccmp_frame_t f = {CYW_CCMP_OFDM, 24, length};
//     cyw_ccmp_go_on(key, f, room, sizeof room);  // instead of cyw_rx_go_on()
//     ... the acknowledgement is loaded, MAC_RX_STATUS reports the end of the frame
//     good = cyw_ccmp_end(f, MAC_TX_CONTROL_START_M | MAC_TX_CONTROL_CHECKSUM_M);  // sends it if valid
//     while (!cyw_rx_there()) ...            // up to 60 us; on timeout call cyw_rx_start() again
//     cyw_ccmp_stop();
//
// The parts of an aggregate (A-MPDU), each let in with MAC_RX_EXPECT and MAC_RX_QUEUE as docs/80211n.md says:
//
//     place = cyw_rx_place();
//     cyw_ccmp_go_on(key, f, room, sizeof room);              // the first one, when it is let in
//     cyw_ccmp_part(f, place + n, room_n, sizeof room_n);     // each other one before it is let in, then cyw_rx_pass(true)
//     good = cyw_ccmp_good(f);                                // at the end of each
//     cyw_ccmp_answer(...);                                   // after the last one
//     cyw_rx_end(true);                                       // after each, and the next may follow at once
//     while (cyw_rx_came(place) < parts) ...
//     cyw_ccmp_stop();
//
// The buffer then contains the CCMP header, the decrypted payload and the 8-byte MIC, which has
// already been verified. The frame checksum no longer matches.
//
// Sending:
//
//     cyw_ccmp_send(key, ofdm);              // before MAC_TX_MOVE
//     ... send the frame with its CCMP header and plaintext payload. The MAC appends the 8-byte MIC:
//         exclude it from MAC_TX_BYTES, but include it in the length in the PLCP header
//     cyw_ccmp_stop();
#pragma once
#include "cyw_rx.h"

enum { CYW_CCMP_DSSS, CYW_CCMP_OFDM, CYW_CCMP_HT };  // 1 to 11 Mb/s, 6 to 54 Mb/s, 802.11n: as MAC_RX_KIND says it
typedef struct {
    uint8_t kind;
    uint8_t head;    // bytes of its header, 24 or 26
    uint16_t bytes;  // with its checksum, as its PLCP header says, or the delimiter of a part
} cyw_ccmp_frame_t;

// key: 16 bytes in their original order
// False: the signal broke off before the MAC could begin. Nothing has changed, and the frame is to be dropped.
// Never tell the DMA and the AES of a frame that broke off before its byte 54: after that the DMA brought no frame any more
bool cyw_ccmp_go_on(const uint16_t key[8], cyw_ccmp_frame_t f, void *room, uint32_t bytes);
void cyw_ccmp_part(cyw_ccmp_frame_t f, uint32_t place, void *room, uint32_t bytes);  // with the key of the first part
// False if the MIC is invalid (wrong key, damaged or modified frame), or not all of the frame came
bool cyw_ccmp_good(cyw_ccmp_frame_t f);
// control: value written to MAC_TX_CONTROL. Before the DMA begins: it needs too long to have the answer wait for it
void cyw_ccmp_answer(uint32_t control);
// cyw_ccmp_good(), cyw_ccmp_answer() if it is and answer is not 0, and cyw_rx_end(). Returns the first
bool cyw_ccmp_end(cyw_ccmp_frame_t f, uint32_t answer);
void cyw_ccmp_send(const uint16_t key[8], bool ofdm);
void cyw_ccmp_stop(void);
