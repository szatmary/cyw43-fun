// SPDX-License-Identifier: MIT
// AES-CMAC (RFC 4493), which proves messages about keys and frames to everybody in a network with WPA3
#pragma once
#include <stdint.h>

// Of `head` and then `data`, as if they were one
void cmac(const uint8_t key[16], const void *head, uint32_t head_bytes, const void *data, uint32_t bytes, uint8_t mac[16]);
