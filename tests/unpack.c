// The unpacker of the chip on a PC, whole images and damaged ones. See offline.py.
// unpack FILE ROUNDS; the file is written by keep() of tools/pack.py
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../firmware/base/unpack.c"

static uint32_t work[UNPACK_WORK / 4], seed = 1;

static uint32_t rnd(uint32_t below) {
    seed = seed * 1103515245 + 12345;
    return (seed >> 8) % below;
}

// Exact sizes, so that the sanitizer sees every access outside of them
static uint32_t unpack_copy(const uint8_t *in, uint32_t packed, const uint8_t *plain, uint32_t bytes, uint32_t crc) {
    uint8_t *from = malloc(packed ? packed : 1), *out = malloc(bytes);
    memcpy(from, in, packed);
    uint32_t result = unpack(from, packed, out, bytes, crc, work);
    assert(result == UNPACK_OK || result == UNPACK_BAD_DATA || result == UNPACK_BAD_CRC);
    if (result == UNPACK_OK)
        assert(!memcmp(out, plain, bytes));
    free(from);
    free(out);
    return result;
}

static void test_move_words(void) {
    uint32_t words[600] = {[0] = 5, [3] = 7, [258] = 9, [259] = 1, [599] = 2};
    const uint8_t list[] = {0, 3, 255, 0, 255, 86};  // words 0, 3, 258 and 599
    move_words(words, list, sizeof list, 0x1000);
    assert(words[0] == 0x1005 && words[3] == 0x1007 && words[258] == 0x1009 && words[259] == 1 && words[599] == 0x1002);
    for (uint32_t i = 1; i < 599; i++)
        assert(i == 3 || i == 258 || i == 259 || !words[i]);
}

int main(int argc, char **argv) {
    test_move_words();
    uint32_t h[3], found = 0;
    FILE *f = argc == 3 ? fopen(argv[1], "rb") : NULL;
    assert(f && fread(h, sizeof h, 1, f) == 1);
    uint32_t packed = h[0], bytes = h[1], crc = h[2], rounds = atoi(argv[2]);
    uint8_t *in = malloc(packed), *bad = malloc(packed), *plain = malloc(bytes);
    assert(fread(in, packed, 1, f) == 1 && fread(plain, bytes, 1, f) == 1);
    fclose(f);

    assert(unpack_copy(in, packed, plain, bytes, crc) == UNPACK_OK);
    assert(unpack_copy(in, packed, plain, bytes, crc ^ 1) == UNPACK_BAD_CRC);
    for (uint32_t n = 0; n < 6; n++)
        assert(unpack_copy(in, n, plain, bytes, crc) == UNPACK_BAD_DATA);
    memcpy(bad, in, packed);
    bad[0] ^= 2;  // a filter that is not known
    assert(unpack_copy(bad, packed, plain, bytes, crc) == UNPACK_BAD_DATA);
    bad[0] = in[0] ^ UNPACK_CONDITIONAL;  // the other filter: right for an image without such branches only
    uint32_t other = unpack_copy(bad, packed, plain, bytes, crc);
    assert(other == UNPACK_OK || other == UNPACK_BAD_CRC);
    for (uint32_t i = 0; i < rounds; i++) {
        assert(unpack_copy(in, rnd(packed - 16), plain, bytes, crc) != UNPACK_OK);  // too short
        memcpy(bad, in, packed);
        for (uint32_t n = 1 + rnd(4); n; n--)
            bad[rnd(packed)] ^= 1 << rnd(8);
        found += unpack_copy(bad, packed, plain, bytes, crc) != UNPACK_OK;
        for (uint32_t k = 1; k < packed; k++)
            bad[k] = rnd(256);
        bad[0] = 0;
        assert(unpack_copy(bad, packed, plain, bytes, crc) != UNPACK_OK);
        unpack_copy(in, packed, plain, 1 + rnd(bytes), crc);  // less room than the image needs
    }
    printf("%u of %u damaged images found, the others gave the right bytes\n", found, rounds);
    free(in);
    free(bad);
    free(plain);
}
