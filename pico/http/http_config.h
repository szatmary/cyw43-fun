// SPDX-License-Identifier: MIT
// Limits of HTTP. Define them for the whole project to change them.
#pragma once

#ifndef HTTP_HEAD_MAX
#define HTTP_HEAD_MAX 2048  // longest first line with all headers, at most 8192. Each socket takes this much RAM of the
                            // Pico, as a power of two
#endif
#ifndef HTTP_IDLE_MS
#define HTTP_IDLE_MS 5000  // a server waits this long for the next request
#endif
#ifndef HTTP_REQUEST_MS
#define HTTP_REQUEST_MS 10000  // from the first byte of a request to the end of its headers
#endif
#ifndef HTTP_STALL_MS
#define HTTP_STALL_MS 15000  // the other side neither sends nor takes a byte, and it should
#endif
#ifndef HTTP_RATE_MS
#define HTTP_RATE_MS 20000  // in each such period a client has to send HTTP_RATE_BYTES of the body of its request, or its rest.
#endif                      // Only time in which there is room for it counts
#ifndef HTTP_RATE_BYTES
#define HTTP_RATE_BYTES 2000
#endif
#ifndef HTTP_LINGER_MS
#define HTTP_LINGER_MS 1000  // for the client to close after the last reply, so that it can read it
#endif
