// SPDX-License-Identifier: MIT
// HTTP/1.1 client and server, on top of the sockets in the Wi-Fi chip. Requests are file descriptors, used
// with the calls of cyw_net.h: cyw_send(), cyw_recv(), cyw_poll(), cyw_nonblock(), cyw_shutdown(),
// SO_RCVTIMEO, SO_SNDTIMEO and cyw_closesocket().
//
// Functions return -1 and set errno on failure. Besides the errors of sockets:
//   EPROTO      the other side does not follow HTTP/1.1
//   EMSGSIZE    headers over HTTP_HEAD_MAX, our own ones too, a body of 2 GB, or a buffer is too small. Some websites send more than
//               the 2048 bytes of headers that are the default; the CMake option -DHTTP_HEAD_MAX=3072 makes room
//   ETIMEDOUT   the other side was silent for HTTP_STALL_MS, or a client slower than HTTP_RATE_BYTES says
//   ECONNRESET  the connection ended too early
//
// HTTP itself runs on the Pico, inside of the calls of this file and of cyw_net.h. Any call that looks at a socket, or
// waits, also serves all other connections. While a program makes no such call, TCP in the chip goes on, clients can
// connect, and what they send waits; but the library does not answer wrong requests, send the end of a body of unknown
// length, or close connections. Pauses between two calls count as at most one second for the time limits of
// http_config.h, so a client that does nothing stays longer then. A poll every 100 ms is often enough.
//
//   int fd = http_open("GET", "http://example.com/", NULL, 0);
//   int status = http_status(fd, NULL);
//   while ((n = cyw_recv(fd, data, sizeof data, 0)) > 0) ...
//   cyw_closesocket(fd);
#pragma once
#include "cyw_net.h"
#include "../tls/tls_verify.h"
#include "http_config.h"
#ifdef __cplusplus
extern "C" {
#endif

// The first line and the headers of a request or a reply. Large: better static than on the stack
typedef struct {
    int32_t length;       // of the body, -1 = not known in advance
    const char *method;   // these three only in requests
    const char *path;     // %xx is decoded. Has no "." and ".." parts
    const char *query;    // after the '?', not decoded, see http_form_value(). "" = none
    const char *headers;  // see http_header()
    char text[HTTP_HEAD_MAX];
} http_head_t;

// ---- Client -------------------------------------------------------------------------------------

// Starts a request. Waits for the address of the name only; the chip connects on its own.
//   url      http[s]://host[:port][/path][?query]. https needs the CMake option CYW_NET_TLS, without it it is
//            refused with EPROTONOSUPPORT. http_status() tells if the certificate is wrong, see ../tls/cyw_tls.h
//   headers  more lines, each "Name: value\r\n", or NULL. "User-Agent: pico-http" is added if there is none
//   length   of the body that follows with cyw_send(). 0 = none, -1 = not known:
//            cyw_shutdown(fd, SHUT_WR) ends it
// EINVAL = malformed method, URL or headers
int http_open(const char *method, const char *url, const char *headers, int32_t length);
// The same, and the program decides about the server, see cyw_tls_on_verify(). EINVAL = the URL is not https
int http_open_verify(const char *method, const char *url, const char *headers, int32_t length, cyw_tls_verify_t verify,
                     void *arg);

// Waits for the reply and returns its status, for example 200. head may be NULL. After this cyw_recv() gives
// the body, 0 = its end. With cyw_nonblock() -1 and EAGAIN until POLLIN. Redirects are not followed
int http_status(int fd, http_head_t *head);

// With the CMake option CYW_NET_HTTP_GZIP: replies may come packed, which often makes a text four times smaller. From this
// call on a request asks for it ("Accept-Encoding: gzip, deflate") and cyw_recv() gives the unpacked body; `length` of
// its head is -1 then, and what the server said is in its headers "Content-Encoding" and "Content-Length".
//   memory   where the body is unpacked, until this is called again. Servers copy from up to 32768 bytes back, and they
//            cannot be asked for less. With less memory a body that needs more ends with EMSGSIZE, after the bytes
//            before that place. NULL and 0 take it away
// One request at a time uses the memory, from http_open() until it is closed. Others that are opened meanwhile, and those
// with an "Accept-Encoding" of their own, are as without this: they ask for nothing, and get a body as it came.
// cyw_recv() returns 0 only for a body that was complete and had the right checksum, else EPROTO; the bytes before may be
// wrong then. Also EPROTO: http_status() for a reply packed in a way that was not asked for.
// A body can be long and unpack to nothing. cyw_recv() keeps its time limit then too (EAGAIN), and the next call goes on.
// Returns -1 with EBUSY while a request uses the memory, or EINVAL
int http_unpack_window(void *memory, size_t bytes);

// ---- Server -------------------------------------------------------------------------------------

// Connections, keep-alive, time limits and replies to malformed requests are up to the library. Connections take
// sockets, up to all of them. When there is none for a new client, the chip closes the one that has waited longest for
// its next request, also while the program does nothing. If all are busy the new client waits
int http_listen(uint16_t port);

// Waits for the next request. With cyw_nonblock(fd, true) -1 and EAGAIN if there is none; cyw_poll() tells
// with POLLIN. Returns a file descriptor for this request: cyw_recv() gives its body, 0 = the end
int http_accept(int fd, http_head_t *head);

// Starts the reply. Then cyw_send() its body and cyw_closesocket(). Nothing to do for the connection itself:
// the next request on it comes from http_accept() again. Closing without a reply answers with status 500.
//   type     Content-Type, NULL = none
//   length   of the body, -1 = not known: closing ends it. For HEAD the body is taken, but not sent
//   headers  more lines, each "Name: value\r\n", or NULL
// Reply before reading the whole body to refuse it: then the connection ends after the reply
int http_reply(int fd, int status, const char *type, int32_t length, const char *headers);

// ---- Helpers ------------------------------------------------------------------------------------
// Made only of the calls above, in http_helpers.c

// Value of a header, or NULL. The case of the name does not matter
const char *http_header(const http_head_t *head, const char *name);
// A value of a query or of a form ("a=1&b=x%20y"), decoded. Returns its length, or -1 with ENOENT,
// EINVAL (malformed) or EMSGSIZE
int http_form_value(const char *form, const char *name, char *value, size_t size);
// The whole body with a zero byte after it. Returns its length, or -1; EMSGSIZE = it is longer than size - 1
int http_recv_all(int fd, char *data, size_t size);
// Gets a page with a zero byte after it. Returns the status
int http_get(const char *url, char *data, size_t size);
// A whole reply
int http_reply_text(int fd, int status, const char *type, const char *text);

typedef struct {
    const char *method;  // "GET" also gets HEAD
    const char *path;    // "/files/*" stands for everything that starts with "/files/"
    void (*handler)(int fd, const http_head_t *request);  // replies. Must not close
} http_route_t;
// Waits for a request and calls its handler. Answers itself with 404 and 405. Returns 0, or -1 like http_accept()
int http_serve(int fd, const http_route_t *routes, size_t count);

#ifdef __cplusplus
}
#endif
