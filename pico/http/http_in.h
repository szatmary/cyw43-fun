// SPDX-License-Identifier: MIT
// The receiving half of HTTP/1.1: takes the bytes of a request or a reply, gives out its headers as a
// compact list and then its body. Works in place in the ring where TCP puts the bytes, so it needs no buffer.
// All input may be hostile.
//
// The list, with a zero byte after each text and one more at its end:
//   request: method, path (without %xx), query (as it came), then name, value of each header
//   reply:   name, value of each header
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum { HTTP_REQUEST, HTTP_REPLY, HTTP_REPLY_TO_HEAD };  // what to expect

enum { HTTP_IN_HEAD, HTTP_IN_BODY, HTTP_IN_DONE, HTTP_IN_BAD };  // phase

// How the body is packed, "Content-Encoding". Only known with CYW_NET_HTTP_GZIP. OTHER: in another way, or twice
enum { HTTP_CODING_NONE, HTTP_CODING_GZIP, HTTP_CODING_DEFLATE, HTTP_CODING_OTHER };

typedef struct {
    uint8_t phase, state, kind;
    bool http11, close, expects;  // HTTP/1.1, "Connection: close", "Expect: 100-continue"
    bool head;                    // the method is HEAD
    bool mute;                    // takes everything, but there is no result
    bool chunked;
    bool empty;                   // an empty line came before the request
    uint8_t seen;          // headers that may come only once
    uint8_t match, index;  // of the known names or words, and the place in them
    uint8_t name;          // of the current header
    uint8_t dots, byte;    // in a part of the path; of %xx
    uint8_t interim;       // replies 1xx
#ifdef CYW_NET_HTTP_GZIP
    uint8_t coding;        // HTTP_CODING_GZIP ...
#endif
    uint16_t spaces;       // at the end of what has come of a value, where they do not count
    uint16_t head_in, head_out;  // raw and finished bytes of the head
    uint16_t extra;        // bytes around the chunks
    uint16_t status;       // of a reply; after HTTP_IN_BAD of a request, what to answer
    int32_t length;        // of the body, -1 = not known
    uint32_t left;
} http_in_t;

// Counts run freely, the place in the ring is count % size. No byte
// makes more than one. Before the end of the head `out` can also go back
typedef struct {
    char *data;
    uint32_t size;  // a power of two
    uint32_t out;   // the finished bytes end here
    uint32_t in;    // the raw ones start here. Between them is a gap with nothing of use
    uint32_t end;   // and end here
} http_ring_t;

void http_in_start(http_in_t *in, int kind);
// Moves raw bytes to the finished ones, up to the end of the body
void http_in(http_in_t *in, http_ring_t *r);
// The connection has ended. False = in the middle of something
bool http_in_end(http_in_t *in);
bool http_is_token(char c);  // character of a method or of a header's name
