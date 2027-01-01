// SPDX-License-Identifier: MIT
// Runs the MQTT engine (modules/net/mqtt) on the PC for mqtt_native.py: plays the Pico and the glue to TCP.
//   mqtt_native run PORT RX_BYTES TX_BYTES RX_CHUNK TX_CHUNK START   commands from stdin, events to stdout
//   mqtt_native fuzz SEED ROUNDS                                     random input without a network
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "mqtt_args.h"
#include "mqtt_conn.h"

static mqtt_conn_t c;
static uint8_t *rx, *tx;
static uint32_t rx_size, tx_size, rx_chunk, tx_chunk;
static uint32_t rx_out, tx_in, tx_out;  // as the Pico has them
static uint32_t now, window;
static uint32_t reads;  // so many messages the Pico may take

// ---- The Pico -----------------------------------------------------------------------------------

static void put(const void *data, uint32_t n) {
    for (uint32_t i = 0; i < n; i++)
        tx[tx_in++ % tx_size] = ((const uint8_t *)data)[i];
}

static void get(uint32_t at, void *data, uint32_t n) {
    for (uint32_t i = 0; i < n; i++)
        ((uint8_t *)data)[i] = rx[(at + i) % rx_size];
}

static bool write_record(uint32_t flags, const char *topic, const void *data, uint32_t bytes) {
    bool message = !(flags & (MQTT_SUBSCRIBE | MQTT_UNSUBSCRIBE));
    mqtt_record_t r = {strlen(topic) | flags, bytes};
    uint32_t n = message ? bytes : 0, size = sizeof r + strlen(topic) + n;
    assert(size <= tx_size);
    if (size > tx_size - (tx_in - tx_out))
        return false;
    put(&r, sizeof r);
    put(topic, strlen(topic));
    put(data, n);
    return true;
}

static void hex(const uint8_t *data, uint32_t n) {
    for (uint32_t i = 0; i < n; i++)
        printf("%02x", data[i]);
}

static void read_message(bool print) {
    static uint8_t data[65536];
    mqtt_record_t r;
    assert(c.in.out - rx_out >= sizeof r && c.in.out - rx_out <= rx_size);
    get(rx_out, &r, sizeof r);
    uint32_t topic = r.topic & MQTT_TOPIC_BYTES, skip = r.topic & MQTT_QOS1 ? 2 : 0;
    uint32_t size = sizeof r + topic + skip + r.bytes;
    assert(topic && topic <= MQTT_TOPIC_MAX && size <= c.in.out - rx_out);
    get(rx_out + sizeof r, data, topic);
    assert(!memchr(data, 0, topic));
    if (print) {
        printf("message %.*s %x ", (int)topic, data, r.topic >> 12);
        get(rx_out + sizeof r + topic + skip, data, r.bytes);
        hex(data, r.bytes);
        printf(".\n");
    }
    rx_out += size;
}

static int open_engine(const mqtt_options_t *o, uint32_t at) {
    mqtt_setup_t setup;
    const void *texts[MQTT_TEXTS];
    int e = mqtt_options_check(o, "default-id", &setup, texts);
    if (e)
        return e;
    rx_out = tx_in = tx_out = at;
    for (int i = 0; i < MQTT_TEXTS; i++)
        put(texts[i], setup.texts[i]);
    mqtt_rings_t rings = {rx, tx, rx_size, tx_size, at, at};
    e = mqtt_conn_open(&c, &rings, &setup);
    assert(!e && c.ready == tx_in);
    tx_out = tx_in;
    return 0;
}

// ---- TCP ----------------------------------------------------------------------------------------

// Like TCP without copy: bytes are taken from the ring only when they go out, one round later
enum { HELD = 4096 };
static struct {
    const uint8_t *from;  // NULL = own
    uint8_t own;
} held[HELD];
static uint32_t held_count, held_most = HELD;

static void take_pieces(void) {
    for (;;) {
        mqtt_piece_t p = mqtt_conn_tx(&c);
        uint32_t n = p.bytes;
        if (n > tx_chunk)
            n = tx_chunk;
        if (n > held_most - held_count)
            n = held_most - held_count;
        for (uint32_t i = 0; i < n; i++) {
            held[held_count].from = p.copy ? NULL : p.data + i;
            held[held_count++].own = p.data[i];
        }
        mqtt_conn_tx_done(&c, n);
        if (!n)
            return;
    }
}

static mqtt_want_t round_of_engine(void) {
    mqtt_conn_pico(&c, rx_out, tx_in);
    take_pieces();
    mqtt_want_t want = mqtt_conn_poll(&c, now);
    uint32_t out = mqtt_conn_tx_out(&c, held_count);
    assert(out - tx_out <= tx_in - tx_out);
    for (; tx_out != out; tx_out++)
        tx[tx_out % tx_size] = 0xee;  // whoever still needs it gets garbage
    if (mqtt_conn_room(&c) > window)
        window = mqtt_conn_room(&c);
    return want;
}

static void give(const uint8_t *data, uint32_t n) {
    uint8_t *exact = malloc(n);  // the sanitizer sees a read behind it
    memcpy(exact, data, n);
    uint32_t taken = mqtt_conn_rx(&c, exact, n);
    assert(taken == n);
    window -= n;
    free(exact);
}

// ---- Commands -----------------------------------------------------------------------------------

static int net = -1;

static void connect_tcp(int port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (net >= 0)
        close(net);
    net = socket(AF_INET, SOCK_STREAM, 0);
    if (net < 0 || connect(net, (struct sockaddr *)&a, sizeof a) || fcntl(net, F_SETFL, O_NONBLOCK)) {
        perror("connect");
        exit(1);
    }
    held_count = 0;
    window = rx_size;
    rx_out = c.in.out;
    mqtt_conn_pico(&c, rx_out, tx_in);
    mqtt_conn_start(&c, now);
}

static uint32_t unhex(const char *text, uint8_t *to) {
    uint32_t n = 0;
    for (unsigned v; sscanf(text + 2 * n, "%2x", &v) == 1; n++)
        to[n] = v;
    return n;
}

static const char *optional(const char *text) {
    return strcmp(text, "-") ? text : NULL;
}

// False = it has to wait
static bool command(const char *line, int port, uint32_t start) {
    static uint8_t data[65536];
    static char a[6][4096], bytes[131072];
    int n[4];
    if (sscanf(line, "open %4095s %4095s %4095s %4095s %131071s %d %d %d %d", a[0], a[1], a[2], a[3], bytes, &n[0],
               &n[1], &n[2], &n[3]) == 9) {
        mqtt_options_t o = {.client_id = optional(a[0]), .user = optional(a[1]), .password = optional(a[2]),
                            .will_topic = optional(a[3]), .will_data = data, .will_bytes = unhex(bytes, data),
                            .will_qos = n[0], .will_retain = n[1], .persistent = n[2], .keep_alive_s = n[3]};
        printf("opened %d\n", open_engine(&o, start));
    } else if (!strcmp(line, "connect")) {
        connect_tcp(port);
    } else if (sscanf(line, "publish %4095s %131071s %d %d", a[0], bytes, &n[0], &n[1]) == 4) {
        uint32_t flags = (n[0] ? MQTT_QOS1 : 0) | (n[1] ? MQTT_RETAIN : 0);
        return write_record(flags, a[0], data, unhex(bytes, data));
    } else if (sscanf(line, "subscribe %4095s %d %d", a[0], &n[0], &n[1]) == 3) {
        return write_record(MQTT_SUBSCRIBE | (n[0] ? MQTT_QOS1 : 0), a[0], NULL, n[1]);
    } else if (sscanf(line, "unsubscribe %4095s %d", a[0], &n[0]) == 2) {
        return write_record(MQTT_UNSUBSCRIBE, a[0], NULL, n[0]);
    } else if (sscanf(line, "read %d", &n[0]) == 1) {
        reads += n[0];
    } else if (sscanf(line, "time %d", &n[0]) == 1) {
        now += n[0];
    } else if (!strcmp(line, "status")) {
        printf("status %d %d %u %u\n", c.connected, c.error, (unsigned)mqtt_conn_room(&c), (unsigned)(tx_in - tx_out));
    } else if (!strcmp(line, "close")) {
        mqtt_conn_pico(&c, rx_out, tx_in);
        reads = 0;
        mqtt_conn_close(&c);
    } else {
        fprintf(stderr, "unknown command: %s\n", line);
        exit(1);
    }
    return true;
}

static void send_held(void) {
    uint8_t out[HELD];
    for (uint32_t i = 0; i < held_count; i++)
        out[i] = held[i].from ? *held[i].from : held[i].own;
    ssize_t n = held_count ? write(net, out, held_count) : 0;
    if (n <= 0)
        return;  // the receiving side tells about a broken connection
    held_count -= n;
    memmove(held, held + n, held_count * sizeof held[0]);
}

static void receive(void) {
    static uint8_t in[65536];
    uint32_t most = window < rx_chunk ? window : rx_chunk;
    if (!most)
        return;
    ssize_t n = read(net, in, most);
    if (n > 0)
        give(in, n);
    else if (!n || (errno != EAGAIN && errno != EINTR))
        mqtt_conn_rx_end(&c);
}

static void drop_connection(const char *why, int error) {
    printf("%s %d\n", why, error);
    close(net);
    net = -1;
    held_count = 0;
}

static void run(int port, uint32_t start) {
    static char text[262144];
    size_t bytes = 0;
    bool was_connected = false, ended = false;
    uint16_t answered = 0;
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);
    fcntl(0, F_SETFL, O_NONBLOCK);
    while (!ended) {  // at the end of stdin
        ssize_t n = read(0, text + bytes, sizeof text - 1 - bytes);
        ended |= !n;
        bytes += n > 0 ? n : 0;
        text[bytes] = 0;
        char *end = strchr(text, '\n');
        bool idle = !end;
        if (end) {
            *end = 0;
            if (command(text, port, start)) {
                bytes -= end + 1 - text;
                memmove(text, end + 1, bytes);
                ended = false;
            } else {
                *end = '\n';
                idle = true;
            }
        }
        if (net >= 0) {
            send_held();
            receive();
            mqtt_want_t want = round_of_engine();
            if (c.connected && !was_connected)
                printf("connected %d\n", c.session);
            was_connected = c.connected;
            if (c.answered != answered)
                printf("answer %d %d\n", answered = c.answered, c.answer);
            if (want == MQTT_RESET)
                drop_connection("failed", c.error);
            else if (want == MQTT_CLOSE && !held_count)
                drop_connection("closed", 0);
        }
        for (; c.in.size && reads && rx_out != c.in.out && !c.closing; reads--)
            read_message(true);
        if (idle && !held_count)
            poll((struct pollfd[]){{0, POLLIN, 0}, {window ? net : -1, POLLIN, 0}}, 2, 1);
    }
}

// ---- Fuzz ---------------------------------------------------------------------------------------

static uint32_t random_state;

static uint32_t dice(uint32_t n) {
    random_state ^= random_state << 13;
    random_state ^= random_state >> 17;
    random_state ^= random_state << 5;
    return random_state % n;
}

// A packet that a broker could send now. first: nothing else is on its way to the engine
static uint32_t make_packet(uint8_t *to, bool first) {
    uint8_t *p = to;
    if (!c.connected) {
        if (!first || !c.greeted || c.own_left || held_count)
            return 0;
        memcpy(p, (uint8_t[]){0x20, 2, 0, 0}, 4);
        return 4;
    }
    bool is_ours = c.head[0] >> 4 != MQTT_PUBACK && c.head[0] >> 4 != MQTT_PINGREQ;  // has a number of ours
    bool sends = is_ours && (c.own_left || c.topic_left || c.after_left || c.data_left);
    int i = dice(MQTT_INFLIGHT);
    if (first && i < c.slots_sent - sends && !c.slots[i].answered) {
        mqtt_slot_t s = c.slots[i];
        uint32_t kind = tx[(s.at + 1) % tx_size] << 8 & (MQTT_SUBSCRIBE | MQTT_UNSUBSCRIBE);
        bool suback = kind == MQTT_SUBSCRIBE;
        memcpy(p, (uint8_t[]){suback ? 0x90 : kind ? 0xb0 : 0x40, 2 + suback, s.id >> 8, s.id, dice(2)}, 5);
        return 4 + suback;
    }
    if (!dice(8)) {
        memcpy(p, (uint8_t[]){0xd0, 0}, 2);
        return 2;
    }
    uint32_t qos = dice(2), topic = dice(20) ? 1 + dice(30) : 1 + dice(600), data = dice(10) ? dice(200) : dice(3000);
    uint32_t left = 2 + topic + 2 * qos + data;
    *p++ = 0x30 | qos << 1 | dice(2) | (qos && dice(2)) << 3;
    for (; left > 127; left >>= 7)
        *p++ = left | 128;
    *p++ = left;
    *p++ = topic >> 8;
    *p++ = topic;
    memset(p, 'a' + dice(26), topic);
    p += topic;
    if (qos) {
        *p++ = dice(256);
        *p++ = 1 + dice(255);
    }
    for (; data; data--)
        *p++ = dice(256);
    return p - to;
}

static void fuzz_connection(void) {
    static uint8_t stream[8192];
    uint32_t have = 0;
    bool hostile = dice(2);
    held_count = 0;
    window = rx_size;
    rx_out = c.in.out;
    mqtt_conn_pico(&c, rx_out, tx_in);
    mqtt_conn_start(&c, now);
    for (int steps = 20 + dice(600); steps; steps--) {
        uint32_t n = have < 2048 ? make_packet(stream + have, !have) : 0;
        if (n) {
            if (hostile && !dice(60))
                stream[have + dice(n < 8 ? n : 8)] = dice(256);
            if (hostile && !dice(200))
                n = dice(n + 1);
            have += n;
        }
        if (dice(3)) {
            uint32_t kind = dice(6), bytes = dice(150);
            uint32_t flags = kind == 0 ? MQTT_SUBSCRIBE : kind == 1 ? MQTT_UNSUBSCRIBE : kind & 1 ? MQTT_RETAIN : 0;
            static const uint8_t data[150];
            write_record(flags | (dice(2) && kind != 1 ? MQTT_QOS1 : 0), "some/topic", data, 1 + bytes % 149);
        }
        mqtt_want_t want = round_of_engine();
        uint32_t sent = dice(4) ? held_count : dice(held_count + 1);
        held_count -= sent;
        memmove(held, held + sent, held_count * sizeof held[0]);
        n = have < window ? have : window;
        n = dice(2) ? dice(n + 1) : n;
        if (n) {
            give(stream, n);
            have -= n;
            memmove(stream, stream + n, have);
        }
        while (rx_out != c.in.out && dice(3) && !c.closing)
            read_message(false);
        now += !hostile || dice(200) ? dice(100) : dice(70000);
        assert(hostile || !c.error || c.error == MQTT_E_TIMEOUT);
        if (want != MQTT_GO)
            return;
        if (!dice(400) && !c.closing) {
            mqtt_conn_pico(&c, rx_out, tx_in);
            mqtt_conn_close(&c);
        }
    }
}

static void fuzz(uint32_t seed, int rounds) {
    uint32_t errors[MQTT_E_ARGUMENT + 1] = {0}, messages = 0;
    random_state = seed * 2654435761u | 1;
    for (; rounds; rounds--) {
        rx_size = 512u << dice(4);
        tx_size = 512u << dice(4);
        tx_chunk = dice(2) ? 1 + dice(5) : 65536;
        held_most = dice(2) ? 1 + dice(200) : HELD;
        rx = malloc(rx_size);
        tx = malloc(tx_size);
        mqtt_options_t o = {.persistent = dice(2), .keep_alive_s = dice(2) ? 1 + dice(60) : 0};
        int e = open_engine(&o, (dice(2) ? 0u : 0x80000000u) - dice(3000));
        assert(!e);
        for (int i = 1 + dice(5); i && !c.closing; i--) {
            uint32_t was = c.in.out;
            fuzz_connection();
            errors[c.error]++;
            messages += c.in.out - was;
        }
        free(rx);
        free(tx);
    }
    printf("bytes of messages %u, ends", messages);
    for (int i = 0; i <= MQTT_E_ARGUMENT; i++)
        printf(" %u", errors[i]);
    printf("\n");
    assert(!errors[MQTT_E_ARGUMENT]);
}

int main(int count, char **v) {
    if (count == 4 && !strcmp(v[1], "fuzz")) {
        fuzz(strtoul(v[2], NULL, 0), atoi(v[3]));
        return 0;
    }
    if (count != 8)
        return 2;
    rx_size = atoi(v[3]);
    tx_size = atoi(v[4]);
    rx_chunk = atoi(v[5]);
    tx_chunk = atoi(v[6]);
    rx = malloc(rx_size);
    tx = malloc(tx_size);
    run(atoi(v[2]), strtoul(v[7], NULL, 0));
    free(rx);
    free(tx);
    return 0;
}
