#include "cyw_ccmp.h"

enum { PLCP = 6, NUMBER_AT = PLCP + 24, NUMBER = 8, BLOCK = 16 };
enum { TO_AIR = 0x100, OPEN_TO_DMA = 0x8770, SEAL_TO_AIR = 0x1170 };  // MAC_CRYPTO
// Measured: of frames that begin about 2 us after GO most are not acknowledged, of those that begin after 3 to 12 us one
// of eight on a busy channel. The reason is not known, and no register shows when it is ready
enum { BEFORE_AIR = 5 };  // us
// Measured at 24 Mb/s: the unit is through with a frame between 0.9 us before and 0.9 us after the signal ends. A look takes
// about 0.2 us, and the answer begins 10 us after the signal. At the other rates from 1 to 54 Mb/s, from another board, the
// first or the second look was enough
enum { LOOKS = 10 };
enum { GO = 0x305, STOP = 0x309, IDLE = 0x300 };                      // MAC_AES_CONTROL

static void load(const uint16_t key[8]) {
    REG16(MAC_KEY_AT) = 0;
    REG16(MAC_AES_NUMBER_AT) = NUMBER_AT;
    REG16(MAC_AES_MODE) = 0x110;
    for (int i = 0; i < 8; i++)
        REG16(MAC_KEY) = key[i];
}

static void go(bool ofdm) {
    REG16(MAC_AES_CONTROL) = ofdm ? GO | MAC_AES_CONTROL_OFDM_M : GO;
}

bool cyw_ccmp_go_on(const uint16_t key[8], bool ofdm, void *room, uint32_t bytes) {
    uint32_t t = cyw_time_us();
    load(key);
    while (REG16(MAC_RX_BYTES) <= NUMBER_AT + NUMBER + BLOCK)
        if (!(REG16(MAC_RX_STATUS) & MAC_RX_STATUS_SIGNAL_M) || cyw_time_us() - t >= 500)
            return false;
    cyw_rx_to(room, bytes);  // only now: the DMA keeps the first room it is told of (measured), also if the next frame gets another
    REG16(MAC_CRYPTO) = OPEN_TO_DMA;
    go(ofdm);
    REG16(MAC_RX_QUEUE) = 2;
    return true;
}

// AES_STATE becomes 0 when the unit is through with the frame, and WRONG is set just before. So WRONG is read after it: the
// other way round the unit can finish between the two, and a damaged frame looks good
static bool is_good(uint32_t bytes) {
    for (int i = 0; i < LOOKS; i++)
        if (!REG16(MAC_AES_STATE) && REG16(MAC_RX_BYTES) == PLCP + bytes)
            return !(REG16(MAC_CRYPTO) & MAC_CRYPTO_WRONG_M);
    return false;  // the signal broke off, or the unit did not run
}

bool cyw_ccmp_end(uint32_t bytes, uint32_t answer) {
    bool good = is_good(bytes);
    if (good && answer) {  // before the DMA begins: it needs too long to have the answer wait for it
        uint32_t t = cyw_time_us();
        REG16(MAC_CRYPTO) = TO_AIR;
        REG16(MAC_TX_CONTROL) = answer;
        while (!(REG16(MAC_TX_STATUS) & MAC_TX_STATUS_ON_AIR_M) && cyw_time_us() - t < 25) {
        }
        REG16(MAC_CRYPTO) = OPEN_TO_DMA;
    }
    cyw_rx_end();
    return good;
}

void cyw_ccmp_send(const uint16_t key[8], bool ofdm) {
    cyw_ccmp_stop();
    load(key);
    REG16(MAC_CRYPTO) = SEAL_TO_AIR;
    go(ofdm);
    cyw_wait_us(BEFORE_AIR);
}

void cyw_ccmp_stop(void) {
    REG16(MAC_AES_CONTROL) = STOP;
    REG16(MAC_AES_CONTROL) = IDLE;
    REG16(MAC_CRYPTO) = TO_AIR;
}
