// SPDX-License-Identifier: MIT
// What a client and a server of TLS 1.3 both need of the handshake: the numbers of messages and extensions, what both
// offer, lists of extensions, and how messages are cut out of what comes in
#pragma once
#include "wire.h"

enum {  // messages
    CLIENT_HELLO = 1,
    SERVER_HELLO = 2,
    NEW_SESSION_TICKET = 4,
    ENCRYPTED_EXTENSIONS = 8,
    CERTIFICATE = 11,
    CERTIFICATE_REQUEST = 13,
    CERTIFICATE_VERIFY = 15,
    FINISHED = 20,
    KEY_UPDATE = 24,
};

enum {  // extensions
    SERVER_NAME = 0,
    SUPPORTED_GROUPS = 10,
    SIGNATURE_ALGORITHMS = 13,
    RECORD_SIZE_LIMIT = 28,
    PRE_SHARED_KEY = 41,
    SUPPORTED_VERSIONS = 43,
    COOKIE = 44,
    PSK_MODES = 45,
    SIGNATURE_ALGORITHMS_CERT = 50,
    KEY_SHARE = 51,
};

enum { TLS_1_2 = 0x0303, TLS_1_3 = 0x0304, DTLS_1_2 = 0xfefd, DTLS_1_3 = 0xfefc };
enum { HS_MESSAGE_MAX = 1024 };  // of one message. Certificates and requests for one are not stored, and may be longer
enum { HS_SUITES = 3, HS_GROUPS = 2 };
extern const uint16_t hs_suites[HS_SUITES], hs_groups[HS_GROUPS];  // the best one first

#define COUNT(a) (sizeof(a) / sizeof *(a))

bool knows(const uint16_t *list, uint32_t n, uint32_t value);
bool same_bytes(const uint8_t *a, const uint8_t *b, uint32_t n);  // the time does not tell where they differ

void put_numbers(writer_t *w, const uint16_t *list, uint32_t n);  // a list of numbers of 2 bytes
uint8_t *extension(writer_t *w, uint32_t type);                    // begins one, for put_end() with 2

// Each message may have an extension only once. 0 = the list is good, else the alert
int list_fault(reader_t list);
reader_t find_extension(reader_t list, uint32_t type, bool *found);

typedef struct {
    uint8_t message[HS_MESSAGE_MAX];
    uint32_t have, size;  // size: of the message with its head of 4 bytes, known when that is there
} frame_t;

// Takes what belongs to the message in work. True = its head is complete just now: look at message[0] and size, which may
// be too much for message[]. Who takes a message in another way sets have to 0
bool frame_take(frame_t *f, const uint8_t **data, uint32_t *n);
bool frame_whole(const frame_t *f);  // all of it is in message[]. Then set have to 0
// For parts of a message that is not stored: true = r has the next `size` bytes of it
bool frame_collect(frame_t *f, const uint8_t **data, uint32_t *n, uint32_t size, reader_t *r);
