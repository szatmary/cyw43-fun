// SPDX-License-Identifier: MIT
#include "board_stream.h"
#include <stdio.h>
#include <string.h>
#include "cyw_net.h"
#include "pico/stdlib.h"

enum { PAUSE_MS = 100 };
enum { PERIOD = 251, PIECE = 1460 };  // the byte at n is n % PERIOD, in both directions

static int listener = -1, peer = -1;
static uint32_t sent, received, wrong;
static uint32_t moved_in, moved_out;  // when, in ms
static uint8_t pattern[PERIOD + PIECE], in[PIECE];

int board_stream_open(void) {
    if (listener >= 0)
        return 0;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(BOARD_STREAM_PORT)};
    for (uint32_t i = 0; i < sizeof pattern; i++)
        pattern[i] = i % PERIOD;
    listener = socket(AF_INET, SOCK_STREAM, 0);
    return listener < 0 || bind(listener, (struct sockaddr *)&a, sizeof a) || listen(listener, 1) ||
                   cyw_nonblock(listener, true)
               ? -1
               : 0;
}

static uint32_t now_ms(void) {
    return to_ms_since_boot(get_absolute_time());
}

static void moves(const char *name, uint32_t *moved) {
    uint32_t now = now_ms(), ms = now - *moved;
    *moved = now;
    if (ms >= PAUSE_MS)
        printf("pause %s %lu\n", name, ms);
}

static void end(void) {
    moves("in", &moved_in);
    moves("out", &moved_out);
    printf("stream sent=%lu received=%lu wrong=%lu\n", sent, received, wrong);
    cyw_closesocket(peer);
    peer = -1;
}

void board_stream_turn(void) {
    if (listener < 0)
        return;
    if (peer < 0) {
        peer = accept(listener, NULL, NULL);
        if (peer < 0)
            return;
        sent = received = wrong = 0;
        moved_in = moved_out = now_ms();
    }
    int n = recv(peer, in, sizeof in, MSG_DONTWAIT);
    if (!n || (n < 0 && errno != EAGAIN)) {
        end();
        return;
    }
    if (n > 0) {
        wrong += memcmp(in, pattern + received % PERIOD, n) != 0;
        received += n;
        moves("in", &moved_in);
    }
    n = send(peer, pattern + sent % PERIOD, PIECE, MSG_DONTWAIT);
    if (n > 0) {
        sent += n;
        moves("out", &moved_out);
    } else if (errno != EAGAIN)
        end();
}
