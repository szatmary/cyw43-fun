// SPDX-License-Identifier: MIT
// What the chip and the Pico tell each other about ESP-NOW, with our own firmware. See espnow.h
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum { ESPNOW_MOST = 250 };

typedef struct {
    uint8_t from[6];
    int8_t dbm;
    uint8_t bytes;
    bool proven;  // came encrypted with the key of this sender. False: anybody can have sent it,
                  // also under this address. Always false here
    uint8_t data[ESPNOW_MOST];
} espnow_t;

typedef struct {
    uint8_t to[6];
    uint8_t bytes;
    uint8_t random[4];  // another one in each message
    uint8_t data[ESPNOW_MOST];
} espnow_out_t;

typedef enum { ESPNOW_ON_ITS_WAY, ESPNOW_ARRIVED, ESPNOW_NOBODY } espnow_sent_t;
