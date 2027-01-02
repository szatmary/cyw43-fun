// SPDX-License-Identifier: MIT
#pragma once
#include <stdint.h>

// Returns 0 to go on with this server, or an errno, see cyw_tls_on_verify() in cyw_tls.h
typedef int (*cyw_tls_verify_t)(void *arg, int first_fault, const uint8_t key_hash[32]);
