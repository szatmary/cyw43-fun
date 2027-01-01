// A web server and client. TCP and IP run in the Wi-Fi chip, HTTP on the Pico; this program only has file
// descriptors. Commands on USB, with Enter:
//   n my network            its name
//   w my password           joins. Both stay in the RAM, and nothing of the password is shown
//   g http://example.com/   gets this page and shows its start
#include <stdio.h>
#include <string.h>
#include "cyw_http.h"
#include "hardware/adc.h"
#include "pico/cyw43_arch.h"
#include "pico/stdlib.h"

// ---- Pages
// ---------------------------------------------------------------------------------------

static const char page[] =
    "<!doctype html><meta charset=utf-8><meta name=viewport "
    "content='width=device-width'><title>Pico</title>"
    "<style>body{font:1.2em sans-serif;margin:2em}button{font:inherit}</style>"
    "<h1>Pico</h1><p>Temperature: <b id=t></b> &deg;C</p>"
    "<button onclick=led(1)>LED on</button> <button onclick=led(0)>LED off</button>"
    "<script>"
    "led=on=>fetch('/led',{method:'POST',body:'on='+on});"
    "show=async()=>t.textContent=(await(await fetch('/temperature')).json()).celsius;"
    "show();setInterval(show,2000)"
    "</script>";

static void get_page(int fd, const http_head_t *request) {
    http_reply_text(fd, 200, "text/html", page);
}

static void get_temperature(int fd, const http_head_t *request) {
    float volts = adc_read() * 3.3f / 4096;
    char text[40];
    snprintf(text, sizeof text, "{\"celsius\":%.1f}", 27 - (volts - 0.706f) / 0.001721f);
    http_reply_text(fd, 200, "application/json", text);
}

static void post_led(int fd, const http_head_t *request) {
    char form[32], on[4];
    if (http_recv_all(fd, form, sizeof form) < 0) {
        http_reply(fd, errno == EMSGSIZE ? 413 : 400, NULL, 0, NULL);
        return;
    }
    if (http_form_value(form, "on", on, sizeof on) < 0) {
        http_reply_text(fd, 400, "text/plain", "on=0 or on=1\n");
        return;
    }
    cyw43_arch_gpio_put(CYW43_WL_GPIO_LED_PIN, *on == '1');
    http_reply(fd, 204, NULL, 0, NULL);
}

// The length is not known in advance, so it goes out in chunks
static void get_numbers(int fd, const http_head_t *request) {
    if (http_reply(fd, 200, "text/plain", -1, NULL))
        return;
    for (int i = 1; i <= 1000; i++) {
        char line[24];
        int n = snprintf(line, sizeof line, "%d %d\n", i, i * i);
        if (cyw_send(fd, line, n, 0) < 0)
            return;  // the other side has gone
    }
}

static const http_route_t routes[] = {
    {"GET", "/", get_page},
    {"GET", "/temperature", get_temperature},
    {"POST", "/led", post_led},
    {"GET", "/numbers", get_numbers},
};

// ---- Commands
// ------------------------------------------------------------------------------------

static int server = -1;

static void join(const char *ssid, const char *password) {
    cyw_net_info_t info;
    char ip[INET_ADDRSTRLEN];
    if (cyw_net_join(ssid, password, 30000) || cyw_net_info(&info)) {
        printf("not joined: %s\n", strerror(errno));
        return;
    }
    if (server < 0) {
        server = http_listen(80);
        if (server < 0 || cyw_nonblock(server, true)) {
            printf("no server: %s\n", strerror(errno));
            return;
        }
    }
    printf("http://%s/\n", inet_ntop(AF_INET, &info.ip, ip, sizeof ip));
}

static void get(const char *url) {
    static http_head_t head;
    char text[256];
    int fd = http_open("GET", url, NULL, 0), status = fd < 0 ? -1 : http_status(fd, &head);
    if (status < 0) {
        printf("%s\n", strerror(errno));
    } else {
        const char *type = http_header(&head, "Content-Type");
        printf("status %d, %s\n", status, type ? type : "no type");
        int n, all = 0;
        while ((n = cyw_recv(fd, text, sizeof text, 0)) > 0) {
            if (!all)
                printf("%.*s\n", n, text);
            all += n;
        }
        printf("%d bytes%s%s\n", all, n < 0 ? ", then " : "", n < 0 ? strerror(errno) : "");
    }
    if (fd >= 0)
        cyw_closesocket(fd);
}

static void command(char *line) {
    static char ssid[33];
    char *text = line[0] && line[1] == ' ' ? line + 2 : "";
    if (line[0] == 'n')
        snprintf(ssid, sizeof ssid, "%s", text);
    else if (line[0] == 'w')
        join(ssid, text);
    else if (line[0] == 'g')
        get(text);
    else
        printf("commands: n, w, g\n");
}

static void read_commands(void) {
    static char line[200];
    static size_t n;
    int c = getchar_timeout_us(0);
    if (c == PICO_ERROR_TIMEOUT)
        return;
    if (c != '\r' && c != '\n') {
        if (n < sizeof line - 1)
            line[n++] = c;
        return;
    }
    line[n] = 0;
    if (n)
        command(line);
    memset(line, 0, sizeof line);
    n = 0;
}

int main(void) {
    stdio_init_all();
    adc_init();
    adc_set_temp_sensor_enabled(true);
    adc_select_input(4);
    int e = cyw_net_start();
    if (e)
        panic("cyw_net_start: %d", e);
    for (;;) {
        read_commands();
        if (server >= 0 && http_serve(server, routes, count_of(routes)) && errno != EAGAIN)
            printf("server: %s\n", strerror(errno));
    }
}
