#include "cyw_rx.h"

// Some words of ours have to come before each frame, and they are what lets it move: 24 zeros from
// the end of the shared memory. They get to the beginning of the room, and the frame to OFFSET
enum { HEADER_AT = 0x7f4, HEADER_WORDS = 12, OFFSET = CYW_RX_FRAME - 6, PLACES = 16 };
enum { TO_AIR = 0x100, TO_DMA = 0x8300 };  // MAC_CRYPTO

typedef struct {
    uint32_t flags, bytes, at, high;
} place_t;
static volatile place_t ring[PLACES] __attribute__((aligned(sizeof(place_t) * PLACES)));
static uint32_t before;

static uint32_t position(void) {  // in the ring, in bytes
    return REG32(MAC_RX_DMA_STATUS) & (sizeof ring - 1);
}

void cyw_rx_start(void) {
    REG32(MAC_RX_DMA) = 0;
    cyw_wait_us(5);
    REG32(MAC_RX_DMA_RING) = CYW_WIFI_ADDRESS(ring);
    REG32(MAC_RX_DMA_RING_HIGH) = 0;
    REG32(MAC_RX_DMA) = MAC_RX_DMA_ON_M | MAC_RX_DMA_NO_PARITY_M | OFFSET << MAC_RX_DMA_OFFSET_S;
    REG32(MAC_RX_DMA_STOP) = CYW_WIFI_ADDRESS(ring) & 0xffff;  // there is no room yet
    for (uint32_t i = 0; i < HEADER_WORDS; i += 2) {
        REG32(MAC_MEM_ADDR) = 0x10000 | (HEADER_AT + i) / 2;
        REG32(MAC_MEM_DATA) = 0;
    }
    REG16(MAC_RX_LONG) = 2;
    REG16(MAC_CRYPTO) = TO_AIR;  // also after a frame that did not come
}

uint32_t cyw_rx_place(void) {
    return position() / sizeof *ring;
}

void cyw_rx_to_place(uint32_t place, void *room, uint32_t bytes) {
    uint32_t i = place % PLACES;
    ring[i].flags = i == PLACES - 1 ? 1u << 28 : 0;
    ring[i].bytes = bytes;
    ring[i].at = CYW_WIFI_ADDRESS(room);
    REG32(MAC_RX_DMA_STOP) = (CYW_WIFI_ADDRESS(ring) + (i + 1) % PLACES * sizeof *ring) & 0xffff;
}

uint32_t cyw_rx_came(uint32_t place) {
    return (cyw_rx_place() - place) % PLACES;
}

void cyw_rx_to(void *room, uint32_t bytes) {
    cyw_rx_to_place(cyw_rx_place(), room, bytes);
}

static void queue(uint32_t what, bool ht) {
    REG16(MAC_RX_QUEUE) = ht ? (REG16(MAC_RX_QUEUE) & ~3u) | what : what;
}

void cyw_rx_pass(bool ht) {
    queue(2, ht);
}

void cyw_rx_go_on(void *room, uint32_t bytes, bool ht) {
    cyw_rx_to(room, bytes);
    REG16(MAC_CRYPTO) = TO_DMA;  // the way to the DMA leads through it
    cyw_rx_pass(ht);
}

void cyw_rx_end(bool ht) {
    before = position();
    REG16(MAC_RX_HEADER) = HEADER_AT;
    REG16(MAC_RX_HEADER_WORDS) = HEADER_WORDS;
    queue(1, ht);
}

bool cyw_rx_there(void) {
    if (position() == before)
        return false;
    REG16(MAC_CRYPTO) = TO_AIR;
    return true;
}
