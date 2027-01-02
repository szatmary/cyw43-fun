// The native API of addons/esphome on the sockets of a PC: main port encrypted(0|1) small(0|1). The device
// has one entity of each type and two more lights. Lines on stdin:
//   state <entity> <on> <value> <red> <green> <blue>    text <entity> <text>    log <level> <text>    bye    hold <0|1>
//   later <seconds>    the clock of the device goes ahead
// On stdout: "command ..." for each command of a client, "time <seconds>", "clients <n>"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "esphome_conn.h"

enum { CLIENTS = CYW_NET_ESPHOME_CLIENTS, RX = 8192 };
static esphome_device_t device;
static uint8_t commands[256];  // small, so that it gets full
static struct {
    int fd;
    esphome_conn_t conn;
    uint8_t rx[RX], tx[4096];
} clients[CLIENTS];

static uint32_t ahead;

static uint32_t ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000 + ahead;
}

static void random_bytes(void *to, size_t n) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f || fread(to, 1, n, f) != n)
        abort();
    fclose(f);
}

static void add(int type, const char *name, const char *unit, const char *class, const char *icon, int light) {
    esphome_entity_setup_t e = {.type = type, .decimals = 1, .state_class = type == ESPHOME_SENSOR, .light = light,
                                .category = type == ESPHOME_TEXT_SENSOR ? 2 : 0, .min = -10, .max = 50, .step = 0.5f};
    char *p = e.texts;
    const char *t[] = {name, unit, class, icon};
    for (int i = 0; i < 4; i++)
        p = stpcpy(p, t[i]) + 1;
    if (esphome_device_add(&device, &e) < 0)
        abort();
}

static void setup(bool encrypted) {
    esphome_setup_t s = {.name = "cyw-test", .friendly_name = "Test of cyw43-fun", .model = "PC", .version = "1.2",
                         .mac = {0x28, 0xcd, 0xc1, 0, 0xab, 0xcd}, .encrypted = encrypted};
    for (int i = 0; i < 32; i++)
        s.key[i] = i;
    char *const texts[] = {s.name, s.friendly_name, s.model, s.version};
    for (int i = 0; i < 4; i++) {  // without an end
        char *last = i < 3 ? texts[i + 1] - 1 : (char *)s.mac - 1, was[sizeof s.friendly_name];
        uint32_t n = last + 1 - texts[i];
        memcpy(was, texts[i], n), memset(texts[i], 'x', n);
        if (esphome_device_open(&device, &s, commands, sizeof commands, 0))
            abort();
        memcpy(texts[i], was, n);
    }
    if (!esphome_device_open(&device, &s, commands, sizeof commands, 0xffffff00u))  // the counts run over soon
        abort();
    add(ESPHOME_BINARY_SENSOR, "Door", "", "door", "", 0);
    add(ESPHOME_SENSOR, "Temperature", "\u00b0C", "temperature", "", 0);
    add(ESPHOME_SWITCH, "Pump", "", "", "mdi:pump", 0);
    add(ESPHOME_LIGHT, "Lamp \u00e4", "", "", "", ESPHOME_COLOR);
    add(ESPHOME_BUTTON, "Restart", "", "restart", "", 0);
    add(ESPHOME_NUMBER, "Target", "\u00b0C", "temperature", "", 0);
    add(ESPHOME_TEXT_SENSOR, "State", "", "", "", 0);
    add(ESPHOME_LIGHT, "Plain", "", "", "", ESPHOME_ON_OFF);
    add(ESPHOME_LIGHT, "Dim", "", "", "", ESPHOME_DIMMABLE);
    esphome_entity_setup_t bad = {.type = ESPHOME_SWITCH, .texts = "Pump"};
    if (esphome_device_add(&device, &bad) != -2)  // the same name again
        abort();
    memset(bad.texts, 'x', sizeof bad.texts);
    if (esphome_device_add(&device, &bad) != -2)  // without an end
        abort();
}

static void each_news(uint32_t entity) {
    for (int i = 0; i < CLIENTS; i++)
        if (clients[i].fd >= 0)
            esphome_conn_news(&clients[i].conn, entity);
}

static bool hold;
static void command(char *line) {
    unsigned i;
    int on, n = 0;
    esphome_state_t s = {0};
    line[strcspn(line, "\n")] = 0;
    if (sscanf(line, "state %u %d %f %f %f %f", &i, &on, &s.value, &s.red, &s.green, &s.blue) == 6) {
        s.on = on;
        if (esphome_device_state(&device, i, &s, sizeof s))
            each_news(i);
        else
            printf("refused\n");
    } else if (sscanf(line, "text %u %n", &i, &n) == 1 && n) {
        if (esphome_device_state(&device, i, line + n, strlen(line + n)))
            each_news(i);
        else
            printf("refused\n");
    } else if (sscanf(line, "log %u %n", &i, &n) == 1 && n) {
        for (int k = 0; k < CLIENTS; k++)
            if (clients[k].fd >= 0)
                esphome_conn_log(&clients[k].conn, i, line + n, strlen(line + n));
    } else if (sscanf(line, "later %u", &i) == 1)
        ahead += i * 1000;
    else if (sscanf(line, "hold %d", &on) == 1)
        hold = on;
    else if (!strcmp(line, "bye")) {
        for (int k = 0; k < CLIENTS; k++)
            if (clients[k].fd >= 0)
                esphome_conn_bye(&clients[k].conn);
    }
}

static void tell(void) {
    static uint32_t time_seen;
    esphome_command_t c;
    while (!hold && device.ring_out != device.ring_in) {
        for (uint32_t i = 0; i < sizeof c; i++)
            ((uint8_t *)&c)[i] = commands[device.ring_out++ % sizeof commands];
        printf("command %u %u %d %g %g %g %g %g %u\n", c.entity, c.has, c.state.on, c.state.value, c.state.red,
               c.state.green, c.state.blue, c.color_brightness, c.transition_ms);
    }
    if (device.time != time_seen)
        printf("time %u\n", time_seen = device.time);
}

static void end(int i) {
    esphome_conn_forget(&clients[i].conn, &device);
    close(clients[i].fd);
    clients[i].fd = -1;
}

static void serve(int i, bool small) {
    uint8_t b[RX];
    uint32_t room = esphome_conn_room(&clients[i].conn);
    ssize_t n = room ? recv(clients[i].fd, b, small ? 1 : room, MSG_DONTWAIT) : 1;
    if (n == 0 || (n < 0 && errno != EAGAIN)) {
        end(i);
        return;
    }
    if (n > 0 && room)
        esphome_conn_rx(&clients[i].conn, b, n);
    esphome_want_t want = esphome_conn_round(&clients[i].conn, &device, ms());
    const uint8_t *data;
    for (uint32_t bytes; (bytes = esphome_conn_tx(&clients[i].conn, &data));) {
        ssize_t sent = send(clients[i].fd, data, small ? 1 : bytes, MSG_DONTWAIT);
        if (sent <= 0)
            break;
        esphome_conn_given(&clients[i].conn, sent);
        esphome_conn_acked(&clients[i].conn, sent);
    }
    if (want != ESPHOME_GO)
        end(i);
}

int main(int argc, char **argv) {
    if (argc != 4)
        return 2;
    bool small = atoi(argv[3]);
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);
    setup(atoi(argv[2]));
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(atoi(argv[1])), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int listener = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(listener, (struct sockaddr *)&a, sizeof a) || listen(listener, 9)) {
        perror("listen");
        return 1;
    }
    for (int i = 0; i < CLIENTS; i++)
        clients[i].fd = -1;
    printf("ready\n");
    for (bool busy = false;;) {
        struct pollfd p[2] = {{.fd = 0, .events = POLLIN}, {.fd = listener, .events = POLLIN}};
        poll(p, 2, busy ? 0 : 1);
        if (p[0].revents) {
            char line[1000];
            ssize_t n = 0;
            while (n < (ssize_t)sizeof line - 1 && read(0, line + n, 1) == 1 && line[n++] != '\n')
                ;
            if (!n)
                return 0;
            line[n] = 0;
            command(line);
        }
        if (p[1].revents) {
            int fd = accept(listener, NULL, NULL), i = 0;
            while (i < CLIENTS && clients[i].fd >= 0)
                i++;
            if (i == CLIENTS)
                close(fd);
            else {
                clients[i].fd = fd;
                setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
                esphome_conn_open(&clients[i].conn, clients[i].rx, RX, clients[i].tx, sizeof clients[i].tx, ms());
            }
        }
        if (device.is.encrypted && esphome_device_needs_keys(&device)) {
            uint8_t r[32];
            random_bytes(r, sizeof r);
            esphome_device_make_keys(&device, r);
        }
        busy = esphome_device_work(&device);
        for (int i = 0; i < CLIENTS; i++)
            if (clients[i].fd >= 0)
                serve(i, small);
        tell();
    }
}
