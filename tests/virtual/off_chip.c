#include "off_chip.h"
#include <setjmp.h>
#include <string.h>
#include "../../firmware/base/side.h"
#include "mac_ccm.h"
#include "wpa_crypto.h"

static off_chip_t python;

void off_chip_begin(const off_chip_t *p) {
    python = *p;
}

void hmac(const uint8_t *k, uint32_t n, const uint8_t *p, uint32_t bytes, uint8_t out[20]) {
    python.hmac(k, n, p, bytes, out);
}

void back_begin(back_t *b, const uint8_t k[16]) {
    memcpy(b->key, k, 16);
}

void back(back_t *b, uint8_t block[16]) {
    python.aes(b->key, block, true);
}

void mac_aes_key(mac_aes_t *k, const uint8_t key[16]) {
    memcpy(k->schedule, key, 16);
}

void mac_aes(const mac_aes_t *k, uint8_t *block) {
    python.aes((const uint8_t *)k->schedule, block, false);
}

// A calculation runs to its end here, on the same stack, and then jumps back
static void (*calculation)(void);
static jmp_buf back_to_main;

void side_begin(side_work_t *s, uint32_t *memory, uint32_t bytes, void (*work)(void)) {
    calculation = work;
}

void side_go(side_work_t *s) {
    if (!setjmp(back_to_main))
        calculation();
}

void side_wait(void) {
    longjmp(back_to_main, 1);
}

void side_end(side_work_t *s) {}
void side_pause(void) {}
