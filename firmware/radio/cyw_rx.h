// Receives long Wi-Fi frames into RAM by DMA. The MAC stores at most 512 bytes of a frame in its
// shared memory, which the CPU reads word by word. These functions transfer the whole frame, while
// its beginning stays readable in shared memory.
// Frame parsing, checksum verification and acknowledgements are left to the caller. tests/rx.c is a
// short example.
//
//     static uint8_t room[CYW_RX_FRAME + 1600] __attribute__((aligned(16)));
//     cyw_radio_start();
//     cyw_rx_start();                        // once
//     ... a frame is being received, MAC_RX_QUEUE = 0x40, its first 24 bytes are in shared memory
//     cyw_rx_go_on(room, sizeof room, false);  // must be called before the frame ends
//     ... MAC_RX_STATUS reports the end of the frame
//     cyw_rx_end(false);                     // starts the DMA, about 12 us for 1500 bytes
//     while (!cyw_rx_there()) ...            // up to 60 us; on timeout call cyw_rx_start() again
//     MAC_RX_QUEUE = 0x14                    // ready for the next frame
//
// An acknowledgement must start 10 us after the frame, before the checksum of a long frame is
// known. Start it when cyw_rx_there() returns true, and turn the amplifiers off (PHY_TX_GAIN_A and
// _B = 0) if the checksum is wrong. At 160 MHz a 1500-byte frame can be checked in time, at 96 MHz
// it cannot. Encrypted frames do not have this limitation, see cyw_ccmp.h.
#pragma once
#include "cyw_radio.h"

enum { CYW_RX_FRAME = 44 };  // offset of the frame in the buffer; the PLCP header is 6 bytes before it

void cyw_rx_start(void);
// Passes the current frame to the DMA. room: for this frame, aligned to 16 bytes. The longest frame, including its
// checksum, is bytes - CYW_RX_FRAME. Check the length in the PLCP header, and do not call this for longer frames. Until
// cyw_rx_there() returns true, only cyw_ccmp_end() can transmit.
// ht: an 802.11n (HT) frame, which was let in with MAC_RX_QUEUE = 0x20c0, or a part of an aggregate (A-MPDU). Then only the two
// lowest bits of MAC_RX_QUEUE change, as the microcode of the vendor does it: the parts need the others to stay, see docs/80211n.md
void cyw_rx_go_on(void *room, uint32_t bytes, bool ht);
void cyw_rx_to(void *room, uint32_t bytes);  // the two parts of it, which cyw_ccmp_go_on() needs
void cyw_rx_pass(bool ht);
void cyw_rx_end(bool ht);
bool cyw_rx_there(void);  // the whole frame is in the buffer and the transmitter is available

// The parts come faster than the DMA brings them, about 4 us for 100 bytes and 20 us for 1500 after the end of each. So each gets
// its room before the one before it is there: the n-th part of an aggregate has the place cyw_rx_place() + n, with cyw_rx_place()
// asked before the first. cyw_rx_came() tells how many frames the DMA has brought since then
uint32_t cyw_rx_place(void);
void cyw_rx_to_place(uint32_t place, void *room, uint32_t bytes);
uint32_t cyw_rx_came(uint32_t place);
