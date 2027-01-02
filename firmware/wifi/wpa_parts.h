// What both sides of WPA2 and WPA3 need: the messages about keys, their proof, and the keys made of the two random numbers
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum { ACK = 0x80, MIC = 0x100, SECURE = 0x200, ENCRYPTED = 0x1000, PAIR = 8, INSTALL = 0x40 };  // bits at INFO
enum { INFO = 5, COUNTER = 9, NONCE = 17, NUMBER = 65, PROOF_AT = 81, LENGTH = 97, KEY_DATA = 99 };  // in a message, from its version on
enum { WPA_MESSAGE = 512 };  // the longest one
enum { WPA_KEYS = 60 };  // 16 bytes each: for the proof, for the keys inside of messages, for the frames. The rest is not used

// What differs between the two: how the keys are made (SHA-1 or SHA-256) and the messages proved (HMAC-SHA-1 or AES-CMAC)
typedef enum { WPA2, WPA3 } wpa_way_t;
#define KEY_VERSION(way) ((way) == WPA3 ? 0 : 2)  // the lowest 3 bits at INFO
enum { KEY_VERSIONS = 7, VERSION_CMAC = 3 };  // those bits, and another name for what WPA3 does

void wpa_seed(const uint8_t seed[32]);  // first. Random, other ones after each start
void wpa_random(uint8_t out[32]);       // another one each time
// pmk: the key of the network. ap, station: the addresses, then their random numbers
void wpa_pair_keys(wpa_way_t way, const uint8_t pmk[32], const uint8_t ap[6], const uint8_t station[6],
                   const uint8_t ap_nonce[32], const uint8_t station_nonce[32], uint8_t keys[WPA_KEYS]);
bool wpa_same(const uint8_t *a, const uint8_t *b, uint32_t n);  // takes the same time wherever they differ
void wpa_sign(wpa_way_t way, const uint8_t key[16], uint8_t *m, uint32_t bytes);  // where the proof goes there are zeros
bool wpa_proved(wpa_way_t way, const uint8_t key[16], const uint8_t *m, uint32_t bytes);  // at most WPA_MESSAGE
