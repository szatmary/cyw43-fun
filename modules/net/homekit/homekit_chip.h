// SPDX-License-Identifier: MIT
// Calls of the Pico in the chip that are the same with TCP/IP and with Bluetooth
#pragma once
#include "hk.h"
#include "homekit_record.h"

homekit_news_t homekit_take(hk_t *hk);  // the next thing that happened
// bits: an integer, or with is_float a float. False = no such characteristic, or not allowed
bool homekit_put(hk_t *hk, uint32_t id, int32_t bits, bool is_float);
