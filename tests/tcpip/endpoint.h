// One side of the network in sim.c and lease.c: a TCP/IP stack in a shared library, so that several can be in one process, also two
// with the same names. tip_endpoint.c has ours, lwip_endpoint.c has lwIP.
#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef enum { FREE, CONNECTING, CONNECTED, FAILED } condition_t;

typedef struct {
    uint32_t ip, mask, gateway, seed;
    uint32_t first_number;  // of the sequence numbers, 0 = random
    uint8_t mac[6];
    void (*out)(const uint8_t *frame, uint32_t bytes);
} host_t;

typedef struct {
    void (*start)(const host_t *h);
    void (*input)(const uint8_t *frame, uint32_t bytes, uint32_t now_ms);
    void (*round)(uint32_t now_ms);
    // Sockets are numbers from 0, -1 = not possible
    int (*listen)(uint16_t port);
    int (*accept)(int listener);
    int (*connect)(uint32_t ip, uint16_t from_port, uint16_t port);
    uint32_t (*send)(int s, const uint8_t *data, uint32_t bytes);  // gives how many it takes
    uint32_t (*recv)(int s, uint8_t *data, uint32_t bytes);
    bool (*ended)(int s);      // the other side has, and everything is read
    void (*end)(int s);
    void (*close)(int s);
    condition_t (*condition)(int s);
    int (*in_use)(void);       // sockets, packets and blocks that are not free
    void (*counts)(uint32_t *timeouts, uint32_t *fast);
    void (*ask_address)(void);  // with DHCP
    uint32_t (*address)(void);  // 0 = none
} endpoint_t;

extern const endpoint_t endpoint;
