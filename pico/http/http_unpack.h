// SPDX-License-Identifier: MIT
// Bodies of replies that come packed, CMake option CYW_NET_HTTP_GZIP: "Content-Encoding: gzip" and "deflate". The
// program gives the window, see http_unpack_window() in cyw_http.h. There is one, so one request at a time has it, from
// http_open() until it is closed. Only that request asks for a packed reply.
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "http_in.h"

#ifdef CYW_NET_HTTP_GZIP
#define HTTP_ACCEPT "Accept-Encoding: gzip, deflate\r\n"
bool http_unpack_free(void);       // there is a window, and no request has it
void http_unpack_claim(int fd);    // this one has it now
void http_unpack_release(int fd);  // if it has it
// The head of the reply has come. False: the request has the window, and the body is packed in another way than asked for
bool http_unpack_begin(int fd, const http_in_t *in);
bool http_unpacks(int fd);         // the body of this request comes packed and is unpacked
// Takes the next bytes of the body as they came, and gives the application up to `room` bytes. *in_bytes becomes how
// many were used. Returns what it gave, 0 if that needs more of the body, or -EPROTO for a damaged body or one that goes
// on after its end, and -EMSGSIZE if the window is too small for this body. peek: the same bytes come again
int http_unpack(const char *in, uint32_t *in_bytes, void *to, uint32_t room, bool peek);
bool http_unpack_complete(void);   // nothing is missing: the packed body has ended, or it has no bytes at all
#else
#define HTTP_ACCEPT ""
static inline bool http_unpack_free(void) {
    return false;
}
static inline void http_unpack_claim(int fd) {
}
static inline void http_unpack_release(int fd) {
}
static inline bool http_unpack_begin(int fd, const http_in_t *in) {
    return true;
}
static inline bool http_unpacks(int fd) {
    return false;
}
static inline int http_unpack(const char *in, uint32_t *in_bytes, void *to, uint32_t room, bool peek) {
    return 0;
}
static inline bool http_unpack_complete(void) {
    return true;
}
#endif
