# Web server and client

A page with the temperature of the Pico and two buttons for the LED, and a command that downloads a page. TCP and IP run in the Wi-Fi chip, HTTP on the Pico. The program only uses file descriptors, see [cyw_http.h](../../modules/net/http/cyw_http.h):

```c
static void get_page(int fd, const http_head_t *request) {
    http_reply_text(fd, 200, "text/html", page);
}
static const http_route_t routes[] = {{"GET", "/", get_page}};

int server = http_listen(80);
for (;;)
    http_serve(server, routes, count_of(routes));
```

## Usage

Build the examples with `-DCYW_NET_HTTP=ON`. Enter the network name and password over USB; the commands are listed at the top of `main.c`. They are kept only in RAM. Then open the address that the program prints.

| | |
|---|---|
| `GET /` | the page |
| `GET /temperature` | `{"celsius":27.1}` |
| `POST /led` | with the form `on=1` or `on=0` |
| `GET /numbers` | 1000 lines, sent while they are made |

## Test results

The HTTP code was run on two boards (Pico W) with a test program: replies of 500 KB with known and unknown length, bodies of up to 100 KB, 100 requests on one connection, 100 connections, and downloads of 300 KB, all correct. This example itself is only built for the board.

On a Mac, with stubs for the hardware and the HTTP code on the sockets of the system: all four pages with curl, 500 requests from 8 clients at once without a failure, and the command `g` with a local server. `tests/http_native.py` tests the HTTP code itself.

## Limitations

- The server speaks `http` only, no `https`. The command `g` also gets `https://` pages if the build has `-DCYW_NET_TLS=ON`, see [`examples/tls`](../tls). Anybody in the network can switch the LED.
- One request at a time: while a handler waits for the body of a slow client, nobody else gets an answer. The library gives up such a client after 15 s of silence. A client that sends a byte now and then can hold it longer; use `cyw_nonblock()` and `cyw_poll()` instead of `http_serve()` where this matters.
- The client does not follow redirects.
