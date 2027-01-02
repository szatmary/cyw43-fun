// SPDX-License-Identifier: MIT
// The Pico writes records while the chip seals the one before. The bus writes words of 4 bytes: for a part of one it reads
// the word, and puts the other bytes back a little later. Here the chip always works between the two. The other side must
// get the right text.
#include <stdio.h>
#include <stdlib.h>
#include "../firmware/sockets/tls_tight.c"
#include "tls_alone.h"
#undef MIN
#include "pico/stdlib.h"
#include "cyw/program.h"
#include "../pico/sockets/socket.h"

enum { FD = 0, TOTAL = 200000, PLACES = 0x70000 };  // PLACES: where the list is in the chip

tip_t tip;
net_fd_t net_fds[CYW_NET_SOCKETS];
uint32_t cyw_net_chip_places = PLACES;
net_health_t health;
bool work_seeded;
int work_error(int e) { return e; }
uint32_t tip_lock(void) { return 0; }
void tip_unlock(uint32_t was) {}

static void must(bool good, const char *what) {
    if (!good) {
        printf("FAIL %s\n", what);
        exit(1);
    }
}

static uint32_t some(uint32_t most) {
    return rand() % most + 1;
}

static uint8_t pattern(uint32_t at) {
    return at * 7 + at / 251;
}

// ---- The chip ------------------------------------------------------------------------------------

static tip_socket_t *const s = &tip.sockets[FD];
static net_tls_t chip;
static net_places_t places;
static uint32_t listed, tx_out, told, sealed;  // told: what the Pico has written
static bool little;  // the Pico asks for no more room than there always is, see list_room()
static tls_reader_t peer;
static uint32_t arrived;

static void list(const uint8_t *from, uint32_t bytes) {
    places.tx[listed++ % NET_TX_PLACES] = (uint32_t)(from - (uint8_t *)tip_blocks) | bytes << 19;
    tx_out += bytes;
}

static void other_side(uint8_t *data, uint32_t bytes) {
    static uint8_t record[NET_TLS_RECORD];  // its text, which ends with the type if that is TLS 1.3
    static uint32_t texted;
    for (uint32_t n; bytes; data += n, bytes -= n) {
        n = bytes;
        tls_found_t found = tls_reader_take(&peer, data, &n, n);
        must(found != TLS_BROKEN, "a record is damaged");
        must(found != TLS_SURE || peer.type == TLS_DATA, "a record of another type");
        for (uint32_t i = 0; i < peer.gave; i++)
            record[texted++] = data[n - peer.gave + i];
        for (uint32_t i = 0; found == TLS_SURE && i < peer.content; i++)
            must(record[i] == pattern(arrived++), "wrong text");
        if (found == TLS_SURE)
            texted = 0;
    }
}

static void chip_works(void) {
    uint8_t wire[NET_TLS_RECORD];
    if (sealed != told)
        sealed += tls_written(&chip, s, told - sealed);
    uint32_t n = least(s->ready - s->una, some(sizeof wire));
    tip_copy_out(s, 0, wire, n);
    tip_sent_bytes(s, n);
    s->una += n;
    other_side(wire, n);
    for (uint8_t *b; tx_out - sealed <= (little ? NET_TLS_AROUND : 4 * TIP_PART) && (b = tip_grant(s, little ? 1 : 1 + some(2000), &n));)
        list(b, n);
}

// used: bytes of the first block that the handshake had
static void connected(tls_form_t form, bool gcm, uint32_t used) {
    memset(&peer, 0, sizeof peer);
    peer.keys = (tls_keys_t){.key = {1, 2, 3}, .iv = {4, 5, 6}, .aes_bytes = gcm ? 16 : 0};
    peer.form = form;
    chip.writer = (tls_writer_t){peer.keys, form};
    aead_forget();
    tip_start();
    s->state = TIP_OPEN;
    s->lent = true;
    memset(&places, 0, sizeof places);  // nobody has used this socket before
    listed = tx_out = told = sealed = arrived = 0;
    uint32_t room = 1;
    tip_space(s, &room);
    tip_written(s, used);
    tip_sent_bytes(s, used);
    s->una = s->ready;
    uint8_t *rest = tip_space(s, &room);
    list(rest, room);
}

// ---- The bus -------------------------------------------------------------------------------------

void cyw_read(uint32_t address, void *to, size_t bytes) {
    memcpy(to, (uint8_t *)&places + (address - PLACES), bytes);
}

void cyw_write(uint32_t address, const void *from, size_t bytes) {
    uint8_t *to = (uint8_t *)tip_blocks + address;
    for (uint32_t n; bytes; to += n, from = (const uint8_t *)from + n, bytes -= n) {
        uint32_t skip = (uintptr_t)to & 3;
        uint8_t word[4];
        n = least(4 - skip, bytes);
        memcpy(word, to - skip, 4);
        if (n < 4)
            chip_works();
        memcpy(word + skip, from, n);
        memcpy(to - skip, word, 4);
    }
}

// ---- The Pico ------------------------------------------------------------------------------------

static void program(uint32_t most) {  // bytes of text at a time
    net_fd_t *f = &net_fds[FD];
    uint8_t text[3000];
    memset(f, 0, sizeof *f);
    f->head = NET_TLS_HEAD(tls_head(&chip));
    f->tail = NET_TLS_TAIL(tls_head(&chip));
    net_places_begin(FD);
    for (uint32_t sent = 0; arrived < TOTAL;) {
        f->lists[1].listed = tx_out;
        uint32_t n = least(least(net_tls_room(FD, tx_out - f->tx_in), TOTAL - sent), some(most));
        for (uint32_t i = 0; i < n; i++)
            text[i] = pattern(sent + i);
        uint32_t first = n ? some(n) : 0;  // in two parts, as for HTTP
        net_tls_put(FD, text, first);
        net_tls_put(FD, text + first, n - first);
        sent += n;
        if (f->record)
            net_tls_end(FD);
        told = f->tx_in;
        net_places_used(FD);
        if (!n || some(4) == 1)
            chip_works();
    }
}

// The Pico says that it has written a record, but its length cannot be
static void wrong_length(void) {
    connected(TLS_12, false, 1);
    uint32_t n, before = tls_before(&chip.writer), around = before + tls_after(&chip.writer);
    uint8_t *length = tip_ahead(s, before - 2, &n);
    must(n >= 2, "the length is in two places");
    length[0] = 0xff;
    must(!tls_written(&chip, s, around), "a record that is longer than all there is");
    length[0] = length[1] = 0;
    must(!tls_written(&chip, s, around - 1), "no room for the tag");
    must(tls_written(&chip, s, around) == around, "an empty record");
}

int main(void) {
    wrong_length();
    for (tls_form_t form = TLS_12; form <= TLS_13; form++)
        for (int gcm = 0; gcm <= 1; gcm++)
            for (uint32_t used = 1; used <= 40; used++) {
                srand(used);
                connected(form, gcm, used);
                little = used % 2;
                program(little ? 100 : 3000);  // small ones end everywhere, also with only the tag in the next place
            }
    puts("ok");
}
