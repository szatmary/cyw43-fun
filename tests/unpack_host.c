// pico/bus/cyw_unpack.c on a PC: whole images, damaged ones and ones that come through read(). See offline.py.
// unpack_host FILE ROUNDS MOVED; the file is written by keep() of tools/pack.py. The last MOVED bytes of the plain image are
// its moved[] and are not packed.
#include <assert.h>
#include <stdio.h>
#include "../pico/bus/cyw_unpack.c"

static uint8_t *out, *packed_copy;
static uint32_t came, read_at, fail_at = ~0u, seed = 1;

static uint32_t rnd(uint32_t below) {
    seed = seed * 1103515245 + 12345;
    return (seed >> 8) % below;
}

static void write_part(const cyw_program_t *p, uint32_t at, uint32_t *part, uint32_t bytes) {
    assert(at == came && at % 256 == 0 && bytes <= 256 && at + bytes <= p->len && (uintptr_t)part % 4 == 0);
    assert(bytes == 256 || at + bytes == p->len);
    memcpy(out + at, part, bytes);
    memset(part, 0xaa, bytes);  // it may change them
    came += bytes;
}

static bool read_part(void *to, uint32_t bytes) {
    memcpy(to, packed_copy + read_at, bytes);
    read_at += bytes;
    return read_at < fail_at;
}

static int run(const cyw_program_t *like, const uint8_t *from, uint32_t packed, bool by_read) {
    cyw_program_t p = *like;
    packed_copy = malloc(packed);  // exact sizes for the sanitizer
    memcpy(packed_copy, from, packed);
    out = malloc(p.len);
    p.packed_len = packed;
    p.image = by_read ? NULL : packed_copy;
    p.read = by_read ? read_part : NULL;
    came = read_at = 0;
    int e = cyw_unpack(&p, write_part);
    free(packed_copy);
    return e;
}

int main(int argc, char **argv) {
    uint32_t h[3], found = 0;
    FILE *f = argc == 4 ? fopen(argv[1], "rb") : NULL;
    assert(f && fread(h, sizeof h, 1, f) == 1);
    uint32_t packed = h[0], bytes = h[1], rounds = atoi(argv[2]), moved = atoi(argv[3]);
    uint8_t *in_file = malloc(packed), *bad = malloc(packed), *plain = malloc(bytes);
    assert(fread(in_file, packed, 1, f) == 1 && fread(plain, bytes, 1, f) == 1);
    fclose(f);
    assert(moved <= bytes);
    cyw_program_t p = {.len = bytes - moved, .crc = h[2], .move_count = moved, .moved = plain + bytes - moved};
    for (int by_read = 0; by_read < 2; by_read++) {
        assert(run(&p, in_file, packed, by_read) == CYW_OK);
        assert(came == p.len && !memcmp(out, plain, p.len));
        free(out);
    }
    fail_at = packed / 2;
    assert(run(&p, in_file, packed, true) != CYW_OK);
    free(out);
    fail_at = ~0u;
    for (uint32_t i = 0; i < rounds; i++) {
        memcpy(bad, in_file, packed);
        for (uint32_t n = 1 + rnd(4); n; n--)
            bad[rnd(packed)] ^= 1 << rnd(8);
        int e = run(&p, bad, packed, i & 1);
        assert(e == CYW_E_DAMAGED || (e == CYW_OK && !memcmp(out, plain, p.len)));
        found += e != CYW_OK;
        free(out);
        assert(packed < 20 || run(&p, in_file, 1 + rnd(packed - 16), i & 1) == CYW_E_DAMAGED);  // too short
        if (packed >= 20)
            free(out);
    }
    printf("%u of %u damaged images found by the Pico, the others gave the right bytes\n", found, rounds);
    free(in_file);
    free(bad);
    free(plain);
}
