// SPDX-License-Identifier: MIT
// Parts of the Pico's side that are the same with TCP/IP and with Bluetooth
#pragma once
#include "cyw_homekit.h"
#include "hk_types.h"
#include "homekit_record.h"

homekit_event_t homekit_event(const homekit_news_t *news);
