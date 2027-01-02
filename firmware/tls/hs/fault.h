// SPDX-License-Identifier: MIT
// Why a handshake ends: the alert for the server, and the reason for the program
#pragma once
#include <stdint.h>

typedef enum {
    HS_FINE,
    HS_PROTOCOL,  // EPROTO   the server breaks the rules, or we have nothing in common
    HS_DAMAGED,   // EBADMSG  a signature or a checksum is wrong, or a certificate is malformed
    HS_NAME,      // ENXIO    the certificate is for another name
    HS_DATE,      // ESTALE   it is too old, or not valid yet
    HS_TRUST,     // EPERM    no root that we have has signed it
    HS_RANDOM,    // EIO      there are no random numbers
} hs_error_t;

typedef struct {
    uint8_t alert;  // 0 = none
    hs_error_t error;
} hs_fault_t;

enum {  // alerts (RFC 8446, 6)
    UNEXPECTED_MESSAGE = 10,
    BAD_RECORD_MAC = 20,
    RECORD_OVERFLOW = 22,
    HANDSHAKE_FAILURE = 40,
    BAD_CERTIFICATE = 42,
    UNSUPPORTED_CERTIFICATE = 43,
    CERTIFICATE_EXPIRED = 45,
    ILLEGAL_PARAMETER = 47,
    UNKNOWN_CA = 48,
    DECODE_ERROR = 50,
    DECRYPT_ERROR = 51,
    PROTOCOL_VERSION = 70,
    INTERNAL_ERROR = 80,
    USER_CANCELED = 90,
    MISSING_EXTENSION = 109,
    UNSUPPORTED_EXTENSION = 110,
};
