// Two large programs, one as large as the chip can just unpack, and one a little too large for that. The Pico unpacks it
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pico/stdlib.h"
#include "cyw/program.h"
#include "large_chip.h"
#include "large_pico.h"
#include "programs.h"

static const uint8_t *next_byte;

static bool read_image(void *to, uint32_t bytes) {
    memcpy(to, next_byte, bytes);
    next_byte += bytes;
    return true;
}

typedef struct taken {
    struct taken *next;
} taken_t;

// Takes the whole heap but one block of about `bytes`
static taken_t *leave(uint32_t bytes) {
    void *volatile room = malloc(bytes);  // volatile: or GCC leaves out the pair of malloc() and free()
    taken_t *all = NULL, *t;
    for (uint32_t n = 1 << 16; n >= 32; n /= 2)
        while ((t = malloc(n))) {
            t->next = all;
            all = t;
        }
    free(room);
    return all;
}

static void give_back(taken_t *all) {
    while (all) {
        taken_t *next = all->next;
        free(all);
        all = next;
    }
}

static uint8_t *damaged_copy(const uint8_t *from, uint32_t bytes, uint32_t at) {
    uint8_t *copy = malloc(bytes);
    hard_assert(copy);
    memcpy(copy, from, bytes);
    copy[at] ^= 0x10;
    return copy;
}

// which: 0 the chip unpacks it, 1 the Pico. heap: bytes that malloc() can still give, 0 = all. damage: this byte of the
// packed image is wrong, or of the list of moved words after it; -1 = none. read: the image comes through read().
// watchdog: ms in which cyw_run() has to end, 0 = it is fed
void start_program(const char *line) {
    char *s = (char *)line + 1;
    bool on_pico = strtol(s, &s, 0);
    uint32_t heap = strtol(s, &s, 0);
    int32_t damage = strtol(s, &s, 0);
    bool by_read = strtol(s, &s, 0);
    uint32_t watchdog = strtol(s, &s, 0);
    cyw_program_t p = on_pico ? large_pico : large_chip;
    uint32_t packed = 0, who = 0, used = mallinfo().uordblks;
    uint8_t *copy = NULL;
#if CYW_FIRMWARE_COMPRESSED
    packed = p.packed_len;
    who = p.unpacker ? 1 : p.unpack ? 2 : 0;
    if (damage >= 0 && damage < (int32_t)packed)
        p.image = copy = damaged_copy(p.image, packed, damage);
    else if (damage >= 0)
        p.moved = copy = damaged_copy(p.moved, p.move_count, damage - packed);
#endif
    next_byte = p.image;
    if (by_read)
        p.read = read_image;
    taken_t *taken = heap ? leave(heap) : NULL;
    uint32_t free_before = cyw_wifi_free(), wrong = 0;
    if (watchdog)
        stop_feeding(watchdog);
    uint32_t t = time_us_32();
    int e = cyw_run(&p);
    uint32_t us = time_us_32() - t;
    if (watchdog)
        feed_again();
    int call = cyw_call(&p, 1, 0, 0, 0, 0, &wrong, 1000);
    int stopped = cyw_stop(&p);
    give_back(taken);
    free(copy);
    printf("P who=%lu packed=%lu moves=%lu run=%d us=%lu call=%d wrong=%lu stop=%d lost=%ld heap=%ld\n", who, packed,
           p.move_count, e, us, call, wrong, stopped, free_before - cyw_wifi_free(), (long)(mallinfo().uordblks - used));
}
