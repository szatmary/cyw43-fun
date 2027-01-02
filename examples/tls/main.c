// Gets web pages over HTTPS. TLS, TCP and the check of the certificate run in the Wi-Fi chip next to its
// firmware; this program only has a file descriptor with the plain text. Commands on USB, with Enter:
//   w                      joins a network, asks for its name and password; they are not stored
//   g https://host/path    gets a page and prints the beginning of it
//   s                      how much memory the vendor firmware has free. Our own (CYW_NET_BARE) has no heap
// The second visit of a server is much faster, the chip goes on with the old session.
#include <stdio.h>
#include <string.h>
#include "pico/stdlib.h"
#include "cyw/host.h"
#include "cyw_http.h"
#include "cyw_tls.h"

enum { SHOW = 1000, PATIENCE = 30000 };  // bytes, ms

static const char *line(void) {
    static char text[400];
    for (uint32_t n = 0;;) {
        int c = getchar_timeout_us(1000);
        cyw_print_log();
        if ((c == '\r' || c == '\n') && n) {
            text[n] = 0;
            return text;
        }
        if (c >= ' ' && n < sizeof text - 1)
            text[n++] = c;
    }
}

static void join(void) {
    char name[33];
    int e = cyw_net_start();
    if (e) {
        printf("the Wi-Fi chip does not start: %s\n", cyw_strerror(e));
        return;
    }
    printf("name: ");
    snprintf(name, sizeof name, "%s", line());
    printf("\npassword: ");
    char *password = (char *)line();
    printf("\n");
    e = cyw_net_join(name, password, PATIENCE);
    memset(password, 0, strlen(password));
    printf("%s\n", e ? strerror(errno) : "joined");
}

static const char *explain(int e) {
    switch (e) {  // see cyw_tls.h and cyw_http.h
    case ENOENT: return "no such name";
    case EMSGSIZE: return "the server sends more than HTTP_HEAD_MAX bytes of headers";
    case ENXIO: return "the certificate is for another name";
    case ESTALE: return "the certificate is too old, or not valid yet";
    case EPERM: return "the root of the certificate is not in tls_roots.h";
    case ETIME: return "the time is not known, so the certificate cannot be checked";
    default: return strerror(e);
    }
}

static void get(const char *url) {
    absolute_time_t start = get_absolute_time();
    int fd = http_open("GET", url, NULL, 0), status = fd < 0 ? -1 : http_status(fd, NULL), n = status;
    uint32_t bytes = 0, connected = absolute_time_diff_us(start, get_absolute_time()) / 1000;
    if (status >= 0)
        printf("status %d after %lu ms\n", status, connected);
    while (status >= 0) {
        static char text[1024];
        n = cyw_recv(fd, text, sizeof text, 0);
        if (n <= 0)
            break;
        if (bytes < SHOW)
            printf("%.*s", (int)MIN(n, SHOW - bytes), text);
        bytes += n;
    }
    int e = errno;
    if (fd >= 0)
        cyw_closesocket(fd);
    printf("\n---- %lu bytes in %lu ms%s%s\n", bytes, (uint32_t)(absolute_time_diff_us(start, get_absolute_time()) / 1000),
           n < 0 ? ", " : "", n < 0 ? explain(e) : "");
}

int main(void) {
    stdio_init_all();
    while (true) {
        const char *text = line();
        if (text[0] == 'w')
            join();
        else if (text[0] == 'g' && text[1] == ' ')
            get(text + 2);
#if !CYW_NET_BARE
        else if (text[0] == 's')
            printf("the chip has %lu bytes free\n", cyw_wifi_free());
#endif
        else
            printf("w, g https://host/path, s\n");
    }
}
