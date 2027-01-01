// SPDX-License-Identifier: MIT
// Runs the DHCP and DNS server of the access point (modules/net/ap) and its WPA2 key, and the look at what a network offers, on the PC for ap_native.py.
//   ap_native                     commands from stdin, one answer of several lines to each, "." ends it
//   ap_native fuzz SEED ROUNDS    random input
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dhcp_server.h"
#include "dns_server.h"
#include "offer.h"
#include "wpa_key.h"

static dhcp_server_t s;
static dhcp_reply_t reply;
static bool talks = true;
static uint32_t used_ip;  // somebody with this MAC answers to ARP for it
static uint8_t used_mac[6];

void dhcp_server_probe(uint32_t ip) {
    if (talks)
        printf("probe %08x\n", ip);
}

bool dhcp_server_taken(uint32_t ip, const uint8_t mac[6]) {
    return ip == used_ip && memcmp(mac, used_mac, 6);
}

static uint32_t from_hex(const char *text, uint8_t *to, uint32_t size) {
    uint32_t n = 0;
    for (unsigned v; n < size && sscanf(text + 2 * n, "%2x", &v) == 1; n++)
        to[n] = v;
    return n;
}

static void print(const uint8_t *data, uint32_t n) {
    for (uint32_t i = 0; i < n; i++)
        printf("%02x", data[i]);
    printf("\n");
}

static void print_reply(void) {
    printf("reply %08x ", reply.ip);
    for (int i = 0; i < 6; i++)
        printf("%02x", reply.mac[i]);
    printf(" ");
    print(reply.data, sizeof reply.data);
}

// A copy that ends where the message ends, so that the sanitizer sees each byte read after it
static uint8_t *exact(const uint8_t *data, uint32_t n) {
    uint8_t *p = malloc(n ? n : 1);
    assert(p);
    memcpy(p, data, n);
    return p;
}

static void commands(void) {
    static char line[8192], word[16], text[8000], who[16], who_name[128], who_password[128];
    static uint8_t data[4096], out[DNS_REPLY_MAX];
    uint8_t mac[6];
    while (fgets(line, sizeof line, stdin)) {
        uint32_t a = 0, b = 0, c = 0, n;
        *text = 0;
        sscanf(line, "%15s", word);
        if (!strcmp(word, "start") && sscanf(line, "%*s %x %x %x", &a, &b, &c) == 3) {
            used_ip = 0;
            printf("%d\n", dhcp_server_start(&s, a, b, c));
        } else if (!strcmp(word, "in") && sscanf(line, "%*s %u %12s %7999s", &a, who, text) >= 2) {
            from_hex(who, mac, 6);
            n = from_hex(text, data, sizeof data);
            uint8_t *p = exact(data, n);
            if (dhcp_server_input(&s, a, mac, p, n, &reply))
                print_reply();
            free(p);
        } else if (!strcmp(word, "round") && sscanf(line, "%*s %u", &a) == 1) {
            while (dhcp_server_round(&s, a, &reply))
                print_reply();
        } else if (!strcmp(word, "used") && sscanf(line, "%*s %x %12s", &used_ip, who) == 2) {
            from_hex(who, used_mac, 6);
        } else if (!strcmp(word, "find") && sscanf(line, "%*s %12s", who) == 1) {
            from_hex(who, mac, 6);
            printf("%08x\n", dhcp_server_find(&s, mac));
        } else if (!strcmp(word, "dns") && sscanf(line, "%*s %x %7999s", &a, text) >= 1) {
            n = from_hex(text, data, sizeof data);
            uint8_t *p = exact(data, n);
            print(out, dns_server_answer(p, n, a, out));
            free(p);
        } else if (!strcmp(word, "key") && sscanf(line, "%*s %127s %127s", who_name, who_password) == 2) {
            uint8_t name[32], password[63];
            a = from_hex(who_name, name, sizeof name);
            b = from_hex(who_password, password, sizeof password);
            wpa_key_t k;
            wpa_key_start(&k, name, a, password, b);
            while (!wpa_key_step(&k))
                ;
            for (int i = 0; i < 8; i++)
                printf("%08x", k.key[i]);
            printf("\n");
        } else if (!strcmp(word, "offer")) {
            n = sscanf(line, "%*s %7999s", text) == 1 ? from_hex(text, data, sizeof data) : 0;
            uint8_t *p = exact(data, n);
            printf("%u\n", offer_of(p, n));
            free(p);
        } else {
            abort();
        }
        printf(".\n");
        fflush(stdout);
    }
}

// ---- Random input -------------------------------------------------------------------------------

static uint32_t pick(uint32_t n) {
    return (uint32_t)rand() % n;
}

static uint32_t random_dhcp(uint8_t *d, const uint8_t mac[6]) {
    static const uint8_t options[] = {0, 1, 50, 53, 54, 55, 61, 255};
    uint32_t n = 240;
    memset(d, 0, 240);
    d[0] = d[1] = 1;
    d[2] = 6;
    d[10] = pick(2) << 7;
    if (!pick(3))
        memcpy(d + 12, (uint8_t[]){192, 168, 4, pick(20)}, 4);
    memcpy(d + 28, mac, 6);
    memcpy(d + 236, (uint8_t[]){99, 130, 83, 99}, 4);
    memcpy(d + n, (uint8_t[]){53, 1, pick(10)}, 3);
    n += 3;
    for (uint32_t k = pick(5); k--;) {
        bool address = pick(2);
        uint32_t bytes = pick(8) ? 4 : pick(256);
        d[n++] = address ? 50 + 4 * pick(2) : options[pick(sizeof options)];
        d[n++] = bytes;
        for (uint32_t i = 0; i < bytes; i++)
            d[n + i] = address && i < 4 ? (const uint8_t[]){192, 168, 4, pick(20)}[i] : pick(256);
        n += bytes;
    }
    if (pick(4))
        d[n++] = 255;
    return n;
}

static uint32_t random_dns(uint8_t *d) {
    uint32_t n = 12;
    memset(d, 0, 12);
    d[2] = pick(3) ? 1 : pick(256);
    d[5] = pick(8) ? 1 : pick(3);
    for (uint32_t k = pick(8); k--;) {
        uint32_t bytes = pick(20) ? 1 + pick(63) : pick(256);
        d[n++] = bytes;
        for (uint32_t i = 0; i < bytes; i++)
            d[n++] = pick(256);
    }
    memcpy(d + n, (uint8_t[]){0, 0, pick(4) ? 1 : 28, 0, 1}, 5);
    return n + 5;
}

static uint32_t damage(uint8_t *d, uint32_t n) {
    for (uint32_t k = pick(3) ? 0 : pick(4); k--;)
        d[pick(n)] = pick(256);
    return pick(4) ? n : pick(n + 1);
}

static void check_leases(void) {
    for (int i = 0; i < CYW_NET_AP_LEASES; i++) {
        const lease_t *a = &s.lease[i];
        assert(a->state <= LEASE_TAKEN);
        for (int k = 0; k < i; k++) {
            const lease_t *b = &s.lease[k];
            bool both = a->state && b->state && a->state != LEASE_TAKEN && b->state != LEASE_TAKEN;
            assert(!both || memcmp(a->mac, b->mac, 6));  // a device has one address
        }
    }
}

static void check_reply(void) {
    uint32_t ip = (uint32_t)reply.data[16] << 24 | reply.data[17] << 16 | reply.data[18] << 8 | reply.data[19];
    assert(reply.data[0] == 2 && reply.ip);
    assert(!ip || (ip > s.ip && ip <= s.ip + CYW_NET_AP_LEASES));  // the server is the first of the network
}

static void fuzz(uint32_t seed, uint32_t rounds) {
    static uint8_t d[4096], out[DNS_REPLY_MAX];
    uint32_t now = ~0u - 1000000, answers = 0;  // the time overflows on the way
    talks = false;
    srand(seed);
    assert(dhcp_server_start(&s, 0xc0a80401, 0xffffff00, true));
    for (uint32_t i = 0; i < rounds; i++) {
        uint8_t mac[6] = {2, 0, 0, 0, 0, pick(40)};
        uint32_t n = damage(d, random_dhcp(d, mac));
        uint8_t *p = exact(d, n);
        now += pick(50) ? pick(1000) : pick(700000);
        used_ip = s.ip + pick(20);
        if (dhcp_server_input(&s, now, mac, p, n, &reply)) {
            check_reply();
            answers++;
        }
        free(p);
        while (dhcp_server_round(&s, now, &reply)) {
            check_reply();
            answers++;
        }
        check_leases();
        n = damage(d, random_dns(d));
        p = exact(d, n);
        n = dns_server_answer(p, n, s.ip, out);
        assert(n <= sizeof out);
        free(p);
        n = pick(64);
        for (uint32_t i = 0; i < n; i++)
            d[i] = pick(4) ? pick(6) : pick(256);
        if (n > 1)
            memcpy(d, (uint8_t[]){48, pick(3) ? n - 2 : pick(64)}, 2);
        p = exact(d, n);
        n = offer_of(p, n);
        assert(n && n <= (OFFERS_WPA3 | OFFERS_OTHER));
        free(p);
    }
    printf("%u answers\n", answers);
}

int main(int count, char **argument) {
    if (count == 4)
        fuzz(atoi(argument[2]), atoi(argument[3]));
    else
        commands();
}
