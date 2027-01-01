// SPDX-License-Identifier: MIT
// The key that WPA2 makes of a network's name and password (IEEE 802.11, PBKDF2 with HMAC-SHA-1). The firmware can do
// that too, but then the Wi-Fi chip stands still for 2.2 s, with its TCP/IP and its access point. An RP2040 takes 0.6 s.
#pragma once
#include <stddef.h>
#include <stdint.h>

// As 64 hexadecimal digits without an end. At most 32 bytes of name and 63 of password
void wpa_key(const char *name, size_t name_bytes, const char *password, size_t password_bytes, char key[64]);
