// Two TCP/IP stacks in a simulated network: loss, delay, doubles, another order, damaged packets. Time is simulated and
// all chance comes from the seed, so a run can be repeated. Every byte that arrives is checked.
//   sim a.so b.so [name=value ...]      a connects to b. The names are in `options` below
#include <dlfcn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "endpoint.h"

enum { PORT = 80, ID_BYTES = 4 };

static struct {
    uint32_t seed, loss, doubles, reorder, damage;  // of 10000 packets
    uint32_t delay_us, kbit, queue;                 // each way; kbit of the network in each direction
    uint32_t flows, at_once, up, down;              // up: bytes from a to b
    uint32_t vary;                                  // 1 = random numbers of bytes up to `up` and `down`
    uint32_t slow;                                  // readers of b: bytes in a ms, 0 = at once
    uint32_t stuck;                                 // so many of the flows are never read in b until all others are done
    uint32_t hurry;                                 // 1 = a closes without waiting for the end of b
    uint32_t limit_s;
    uint32_t together;                              // 1 = both sides connect to each other at once, without a listener
    uint32_t lose_data;                             // loses this segment with data, and no other (from 1)
    uint32_t trace;                                 // 1 = prints all frames
    uint32_t wrap;                                  // the sequence numbers start so much before 2^32
} o = {.seed = 1, .delay_us = 2000, .kbit = 20000, .queue = 64, .flows = 1, .at_once = 1, .limit_s = 600};

static const struct {
    const char *name;
    uint32_t *to;
} options[] = {
    {"seed", &o.seed}, {"loss", &o.loss}, {"doubles", &o.doubles}, {"reorder", &o.reorder}, {"damage", &o.damage},
    {"delay_us", &o.delay_us}, {"kbit", &o.kbit}, {"queue", &o.queue}, {"flows", &o.flows}, {"at_once", &o.at_once},
    {"up", &o.up}, {"down", &o.down}, {"vary", &o.vary}, {"slow", &o.slow}, {"stuck", &o.stuck}, {"hurry", &o.hurry},
    {"limit_s", &o.limit_s}, {"together", &o.together}, {"lose_data", &o.lose_data}, {"trace", &o.trace},
    {"wrap", &o.wrap},
};

static uint64_t now;  // us
static uint32_t chance_state;

static void fail(const char *text, ...) {
    va_list a;
    va_start(a, text);
    printf("FAIL at %.3f s: ", now / 1e6);
    vprintf(text, a);
    printf("\n");
    exit(1);
}

static uint32_t chance(uint32_t below) {
    chance_state ^= chance_state << 13;
    chance_state ^= chance_state >> 17;
    chance_state ^= chance_state << 5;
    return below ? chance_state % below : 0;
}

static bool happens(uint32_t of_10000) {
    return of_10000 && chance(10000) < of_10000;
}

// ---- Network -------------------------------------------------------------------------------------

typedef struct packet {
    struct packet *next;
    uint64_t at;
    uint32_t bytes;
    int to;
    uint8_t data[];
} packet_t;

static const endpoint_t *side[2];
static packet_t *on_the_way;
static uint64_t busy_until[2];
static uint32_t data_frames;
static struct {
    uint32_t frames, segments, again, needless, acks;  // segments: with data; needless: of which all had got there before
    uint64_t bytes, end;                               // end: 1 << 32 | the highest number sent
    uint32_t first;                                    // the number of the SYN
    bool *arrived;                                     // for each byte, with one flow
} sends[2];
static int from;  // who is running
static uint64_t edges[2][65536];  // by the port of a: 1 << 32 | the end of the window that it has told

static void put(const uint8_t *frame, uint32_t bytes, uint64_t at) {
    packet_t *p = malloc(sizeof *p + bytes), **end = &on_the_way;
    *p = (packet_t){.at = at, .bytes = bytes, .to = !from};
    memcpy(p->data, frame, bytes);
    while (*end && (*end)->at <= at)
        end = &(*end)->next;
    p->next = *end;
    *end = p;
}

static uint32_t number(const uint8_t *p, int bytes) {
    uint32_t v = 0;
    while (bytes--)
        v = v << 8 | *p++;
    return v;
}

// With one flow. `lost` = it will not get there
static void count_data(uint32_t seq, uint32_t data, bool lost) {
    __typeof__(sends[0]) *s = &sends[from];
    s->segments++;
    if (s->end && (int32_t)(seq + data - (uint32_t)s->end) <= 0)
        s->again++;
    else
        s->end = 1ull << 32 | (seq + data);
    bool news = false;
    for (uint32_t at = seq - s->first; data; at++, data--) {
        news |= !s->arrived[at];
        s->arrived[at] |= !lost;
    }
    s->needless += !news;
    if (o.trace && !news)
        printf("%27s NEEDLESS\n", "");
}

static void out(const uint8_t *frame, uint32_t bytes) {
    uint32_t data = 0, seq = 0;
    sends[from].frames++;
    sends[from].bytes += bytes;
    if (number(frame + 12, 2) == 0x800 && frame[23] == 6) {
        uint32_t header = (frame[46] >> 4) * 4;
        seq = number(frame + 38, 4);
        data = number(frame + 16, 2) - 20 - header;
        uint64_t *edge = &edges[from][number(frame + (from ? 36 : 34), 2)];
        uint32_t end = number(frame + 42, 4) + number(frame + 48, 2);
        uint64_t *other = &edges[!from][number(frame + (from ? 36 : 34), 2)];
        if (frame[47] & 1)
            *other = 2ull << 32;  // behind the end of the data it does not matter
        if (frame[47] & 6)
            *edge = 0;  // SYN or RST
        else if (*edge == 2ull << 32)
            ;
        else if (*edge && (int32_t)(end - (uint32_t)*edge) < 0)
            fail("%c has made its window smaller by %u", 'a' + from, (uint32_t)*edge - end);
        else
            *edge = 1ull << 32 | end;
        if (frame[47] & 2)
            sends[from].first = seq;
        sends[from].acks += !data && !(frame[47] & 7);
        if (o.trace)
            printf("%10.3f %s %5d>%5d %c%c%c%c seq %u +%u ack %u win %u\n", now / 1e3, from ? "      <" : ">      ",
                   number(frame + 34, 2), number(frame + 36, 2), frame[47] & 2 ? 'S' : '-', frame[47] & 1 ? 'F' : '-',
                   frame[47] & 4 ? 'R' : '-', frame[47] & 16 ? 'A' : '-', seq, data, number(frame + 42, 4),
                   number(frame + 48, 2));
    }
    uint64_t start = busy_until[from] > now ? busy_until[from] : now, air = bytes * 8000ull / o.kbit;
    bool full = start - now > o.queue * (1514 * 8000ull / o.kbit);
    bool lost = full || happens(o.loss) || (data && ++data_frames == o.lose_data);
    if (data && o.flows == 1)
        count_data(seq, data, lost);
    if (!full)
        busy_until[from] = start + air;
    if (lost)
        return;
    uint64_t at = start + air + o.delay_us + (happens(o.reorder) ? chance(8 * o.delay_us) : 0);
    uint8_t changed[1514];
    memcpy(changed, frame, bytes);
    if (number(frame + 12, 2) == 0x800 && happens(o.damage))
        changed[14 + chance(number(frame + 16, 2))] ^= 1 + chance(255);
    put(changed, bytes, at);
    if (happens(o.doubles))
        put(changed, bytes, at + chance(4 * o.delay_us));
}

// ---- Programs on both sides ----------------------------------------------------------------------

typedef struct {
    int socket[2];                  // -1 = none
    uint32_t bytes[2];              // that the side sends, with the number of the flow in front of those of a
    uint32_t sent[2], got[2];       // got: by this side
    bool ended[2], closed[2];
    bool started, done;
    uint64_t last_at;
} flow_t;

static flow_t *flows;
static uint32_t running, finished, next_flow;
static uint64_t longest_pause, last_at, total;
static int listener;
static struct {  // accepted, but the number of the flow has not come yet, or only a part of it
    int socket;
    uint32_t got;
    uint8_t id[ID_BYTES];
} unknown[64];
static uint32_t unknowns;

static uint8_t pattern(uint32_t flow, int by, uint32_t at) {
    return by == 0 && at < ID_BYTES ? flow >> (8 * at) : at * 7 + at / 251 + flow * 13 + by * 101;
}

static void begin(uint32_t i) {
    flow_t *f = &flows[i];
    f->socket[0] = side[0]->connect(0x0200000a, 20000 + i % 40000, PORT);
    f->socket[1] = -1;
    if (o.together) {
        from = 1;
        f->socket[1] = side[1]->connect(0x0100000a, PORT, 20000 + i % 40000);
        from = 0;
    }
    if (f->socket[0] < 0)
        return;  // again later
    f->bytes[0] = ID_BYTES + (o.vary ? chance(o.up + 1) : o.up);
    f->bytes[1] = o.vary ? chance(o.down + 1) : o.down;
    f->started = true;
    f->last_at = now;
    running++;
    next_flow++;
}

static void check(uint32_t i, int me, const uint8_t *data, uint32_t n) {
    flow_t *f = &flows[i];
    for (uint32_t k = 0; k < n; k++)
        if (data[k] != pattern(i, !me, f->got[me] + k))
            fail("flow %u: byte %u to %c is wrong", i, f->got[me] + k, 'a' + me);
    f->got[me] += n;
    if (f->got[me] > f->bytes[!me])
        fail("flow %u: too many bytes to %c", i, 'a' + me);
    if (n && f->bytes[!me] > 100000) {
        if (now - f->last_at > longest_pause && f->got[me] > n)
            longest_pause = now - f->last_at;
        f->last_at = now;
    }
    total += n;
    last_at = now;
}

static void step_flow(uint32_t i, int me) {
    flow_t *f = &flows[i];
    const endpoint_t *e = side[me];
    int s = f->socket[me];
    uint8_t b[4096];
    if (s < 0 || f->closed[me])
        return;
    condition_t c = e->condition(s);
    if (c == FAILED)
        fail("flow %u: the connection of %c failed after %u of %u bytes", i, 'a' + me, f->got[me], f->bytes[!me]);
    if (c != CONNECTED)
        return;
    while (f->sent[me] < f->bytes[me]) {
        uint32_t n = f->bytes[me] - f->sent[me];
        n = n < sizeof b ? n : sizeof b;
        if (o.vary)
            n = 1 + chance(n);
        for (uint32_t k = 0; k < n; k++)
            b[k] = pattern(i, me, f->sent[me] + k);
        uint32_t taken = e->send(s, b, n);
        f->sent[me] += taken;
        if (taken < n)
            break;
    }
    if (f->sent[me] == f->bytes[me] && !f->ended[me]) {
        e->end(s);
        f->ended[me] = true;
    }
    bool stuck = me && i < o.stuck && finished < o.flows - o.stuck;
    uint32_t most = stuck ? 0 : me && o.slow ? o.slow : 1 << 20;
    while (most) {
        uint32_t n = e->recv(s, b, most < sizeof b ? most : sizeof b);
        if (!n)
            break;
        check(i, me, b, n);
        most -= n;
    }
    bool all = f->got[me] == f->bytes[!me];
    if (e->ended(s) && !all)
        fail("flow %u: %c got the end after %u of %u bytes", i, 'a' + me, f->got[me], f->bytes[!me]);
    if (f->ended[me] && all && (e->ended(s) || (o.hurry && !me))) {
        e->close(s);
        f->closed[me] = true;
    }
    if (f->closed[0] && f->closed[1] && !f->done) {
        f->done = true;
        running--;
        finished++;
    }
}

static void step(int me) {
    from = me;
    if (me == 1 && !o.together) {
        for (int s; (s = side[1]->accept(listener)) >= 0;)
            unknown[unknowns].got = 0, unknown[unknowns++].socket = s;
        for (uint32_t k = 0; k < unknowns; k++) {
            uint8_t *b = unknown[k].id;
            unknown[k].got += side[1]->recv(unknown[k].socket, b + unknown[k].got, ID_BYTES - unknown[k].got);
            if (unknown[k].got < ID_BYTES)
                continue;
            uint32_t i = b[0] | b[1] << 8 | b[2] << 16 | (uint32_t)b[3] << 24;
            if (i >= next_flow || flows[i].socket[1] >= 0)
                fail("the first bytes are wrong");
            flows[i].socket[1] = unknown[k].socket;
            flows[i].got[1] = ID_BYTES;
            unknown[k--] = unknown[--unknowns];
        }
    }
    while (!me && running < o.at_once && next_flow < o.flows) {
        uint32_t was = next_flow;
        begin(was);
        if (next_flow == was)
            break;
    }
    for (uint32_t i = next_flow > 2000 ? next_flow - 2000 : 0; i < next_flow; i++)
        if (!flows[i].done)
            step_flow(i, me);
    side[me]->round(now / 1000);
}

static const endpoint_t *load(const char *path) {
    void *d = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    const endpoint_t *e = d ? dlsym(d, "endpoint") : NULL;
    if (!e) {
        fprintf(stderr, "%s\n", dlerror());
        exit(2);
    }
    return e;
}

static void run_until(uint64_t end, bool stop_when_done) {
    uint64_t tick = now;
    while (now < end && !(stop_when_done && finished == o.flows)) {
        if (on_the_way && on_the_way->at <= tick) {
            packet_t *p = on_the_way;
            on_the_way = p->next;
            now = p->at > now ? p->at : now;
            from = p->to;
            side[p->to]->input(p->data, p->bytes, now / 1000);
            step(p->to);
            free(p);
            continue;
        }
        now = tick;
        tick += 1000;
        step(0);
        step(1);
    }
}

int main(int n, char **a) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (int i = 3; i < n; i++) {
        char *value = strchr(a[i], '=');
        bool known = false;
        for (uint32_t k = 0; value && k < sizeof options / sizeof *options; k++)
            if (!strncmp(a[i], options[k].name, value - a[i]) && !options[k].name[value - a[i]]) {
                *options[k].to = strtoul(value + 1, NULL, 0);
                known = true;
            }
        if (!known) {
            fprintf(stderr, "what is %s?\n", a[i]);
            return 2;
        }
    }
    chance_state = o.seed * 2654435761u | 1;
    flows = calloc(o.flows, sizeof *flows);
    for (int i = 0; i < 2; i++)
        sends[i].arrived = calloc(ID_BYTES + 2 + o.up + o.down, 1);
    for (from = 0; from < 2; from++) {
        side[from] = load(a[1 + from]);
        host_t h = {from ? 0x0200000a : 0x0100000a, 0x00ffffff, 0, o.seed * 77 + from, 0u - o.wrap, {2, 0, 0, 0, 0, 1 + from}, out};
        side[from]->start(&h);
    }
    from = 1;
    listener = side[1]->listen(PORT + o.together);
    run_until(o.limit_s * 1000000ull, true);
    if (finished < o.flows) {
        for (uint32_t i = 0; i < next_flow; i++)
            if (!flows[i].done)
                printf("flow %u: a sent %u got %u, b sent %u got %u, closed %d %d\n", i, flows[i].sent[0], flows[i].got[0],
                       flows[i].sent[1], flows[i].got[1], flows[i].closed[0], flows[i].closed[1]);
        fail("only %u of %u are done", finished, o.flows);
    }
    double s = last_at / 1e6;
    run_until(now + 200000000, false);
    uint32_t t, f;
    side[0]->counts(&t, &f);
    printf("kbps=%.0f pause_ms=%.0f s=%.3f timeouts=%u fast=%u\n", total / 1000.0 / s,
           longest_pause / 1e3, s, t, f);
    for (int i = 0; i < 2; i++)
        printf("%c: frames=%u bytes=%llu segments=%u again=%u needless=%u acks=%u\n", 'a' + i, sends[i].frames,
               (unsigned long long)sends[i].bytes, sends[i].segments, sends[i].again, sends[i].needless, sends[i].acks);
    if (side[0]->in_use() || side[1]->in_use() != 1)  // the listener
        fail("in use when all is over: %d in a, %d in b", side[0]->in_use(), side[1]->in_use());
    return 0;
}
