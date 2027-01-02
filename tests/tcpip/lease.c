// A DHCP client with a server that can lose messages:  lease LIBRARY LEASE_S LOST DEAD
// LOST = so many messages in a row get no answer at each renewal. DEAD = 1: the server is gone after the first lease
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "endpoint.h"

enum { SERVER = 0x0200000a, GIVEN = 0x0700000a, MASK = 0x00ffffff };
enum { DISCOVER = 1, OFFER, REQUEST, DECLINE, ACK };
enum { DHCP = 42, OPTIONS = DHCP + 240, LEASES = 5, DELAY_MS = 20 };

static const uint8_t server_mac[6] = {2, 0, 0, 0, 0, 2};
static const endpoint_t *client;
static uint32_t now, step, lease_s, lost, missed;
static bool dead;
static uint32_t renewed;  // when the client last got its address, or got it again
static uint8_t answer[600];
static uint32_t answer_bytes, answer_at;

#define MUST(what, ...) do { \
    if (!(what)) { \
        printf("FAIL line %d at %u ms: " #what " ", __LINE__, now); \
        printf(__VA_ARGS__); \
        exit(1); \
    } \
} while (0)

static void put32(uint8_t *to, uint32_t v) {
    memcpy(to, &v, 4);
}

static void put16(uint8_t *to, uint32_t v) {
    to[0] = v >> 8, to[1] = v;
}

static void answer_arp(const uint8_t *f) {
    memcpy(answer, f + 6, 6);
    memcpy(answer + 6, server_mac, 6);
    memcpy(answer + 12, "\x08\x06\0\1\x08\0\6\4\0\2", 10);
    memcpy(answer + 22, server_mac, 6);
    put32(answer + 28, SERVER);
    memcpy(answer + 32, f + 22, 10);
    answer_bytes = 42, answer_at = now + DELAY_MS;
}

static void answer_dhcp(const uint8_t *f, uint8_t type) {
    memset(answer, 0, sizeof answer);
    memcpy(answer, f + 6, 6);
    memcpy(answer + 6, server_mac, 6);
    uint8_t *ip = answer + 14, *udp = ip + 20, *m = answer + DHCP, *o = answer + OPTIONS;
    memcpy(m, f + DHCP, 240);
    m[0] = 2;
    put32(m + 16, GIVEN);
    uint8_t options[] = {53, 1, type, 54, 4, 10, 0, 0, 2, 1, 4, 255, 255, 255, 0,
                         51, 4, lease_s >> 24, lease_s >> 16, lease_s >> 8, lease_s, 255};
    memcpy(o, options, sizeof options);
    uint32_t bytes = 20 + 8 + 240 + sizeof options, sum = 0;
    answer[12] = 8;
    ip[0] = 0x45, ip[8] = 64, ip[9] = 17;
    put16(ip + 2, bytes);
    put32(ip + 12, SERVER);
    put32(ip + 16, GIVEN);
    for (int i = 0; i < 20; i += 2)
        sum += ip[i] << 8 | ip[i + 1];
    sum = (sum & 0xffff) + (sum >> 16);
    put16(ip + 10, ~(sum + (sum >> 16)));
    put16(udp, 67), put16(udp + 2, 68), put16(udp + 4, bytes - 20);  // without a checksum
    answer_bytes = 14 + bytes, answer_at = now + DELAY_MS;
}

static void on_request(const uint8_t *f) {
    bool renews = f[DHCP + 12];
    uint32_t after = now - renewed, half = lease_s * 500;
    if (!renews) {
        MUST(!renewed || dead, "the client begins from the start");
    } else if (!missed) {  // the first message of this renewal. A step of lwIP is 1 s
        MUST(after + 1100 >= half && after <= half + 100 + 4 * step, "renews after %u ms of %u s", after, lease_s);
    }
    if (renews && (dead || missed < lost)) {
        missed++;
        return;
    }
    missed = 0;
    renewed = now;
    answer_dhcp(f, ACK);
}

static void on_frame(const uint8_t *f, uint32_t bytes) {
    static const uint8_t server[4] = {10, 0, 0, 2};
    if (f[12] == 8 && f[13] == 6 && !memcmp(f + 38, server, 4))
        answer_arp(f);
    if (f[12] != 8 || f[13] || f[23] != 17 || f[37] != 67)
        return;
    for (const uint8_t *o = f + OPTIONS; o < f + bytes && *o != 255; o += *o ? 2 + o[1] : 1)
        if (*o == 53 && o[2] == REQUEST)
            on_request(f);
        else if (*o == 53 && o[2] == DISCOVER && !(dead && renewed))
            answer_dhcp(f, OFFER);
}

int main(int count, char **word) {
    if (count != 5)
        return 2;
    void *d = dlopen(word[1], RTLD_NOW | RTLD_LOCAL);
    client = d ? dlsym(d, "endpoint") : NULL;
    if (!client)
        return 2;
    lease_s = atoi(word[2]), lost = atoi(word[3]), dead = atoi(word[4]);
    host_t h = {.seed = 1, .mac = {2, 0, 0, 0, 0, 1}, .out = on_frame};
    client->start(&h);
    client->ask_address();
    step = lease_s > 10000 ? 100 : 10;
    uint32_t had = 0;
    for (uint32_t end = lease_s * 1000 * (dead ? 2 : LEASES); now < end; now += step) {
        client->round(now);
        if (answer_bytes && now >= answer_at) {
            uint32_t n = answer_bytes;
            answer_bytes = 0;
            client->input(answer, n, now);
        }
        uint32_t ip = client->address();
        if (ip)
            had = now;
        MUST(!ip || ip == GIVEN, "%08x", ip);
        MUST(ip || !renewed || now <= renewed + DELAY_MS + step || dead, "the client is without its address");
    }
    MUST(renewed, "no lease at all");
    uint32_t kept = had - renewed;
    MUST(!dead || (kept + 1200 >= lease_s * 1000 && kept <= lease_s * 1000 + 200), "kept for %u ms of %u s", kept, lease_s);
    return 0;
}
