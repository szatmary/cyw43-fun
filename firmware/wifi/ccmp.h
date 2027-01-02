// The encryption of the frames of WPA2: the keys, the numbers of the frames, and what the MAC does not do: it opens
// only long ones. Frames to everybody may come with TKIP instead, see tkip.h.
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum { CCMP_HEAD = 8, CCMP_PROOF = 8 };      // bytes a frame gets before and after its content
enum { CCMP_PAIR, CCMP_GROUP, CCMP_KEYS = CCMP_GROUP + 4 };  // the keys: with the access point, and four to everybody
extern uint32_t ccmp_wrong, ccmp_old;        // frames thrown away: wrong proof, a number that was there
extern uint32_t ccmp_new;                    // keys that were not there before

// There are two sets of keys, one in use. Another access point is tried with the other set, and the old one is as it was if that fails
enum { CCMP_SETS = 2 };
void ccmp_select(uint32_t set);  // from now on this one, for everything below. Tells the MAC its keys
void ccmp_forget(void);  // all keys of the set
// bytes: 16 = AES, 32 = TKIP, not for CCMP_PAIR. last: number of the last frame that used the key. The one of CCMP_PAIR
// from before still opens frames, until the first comes with the new one
void ccmp_key(uint32_t which, const uint8_t *key, uint32_t bytes, uint64_t last);
// f: a frame with 24 bytes of header, room for CCMP_HEAD and n bytes of content. Makes it ready and returns all its bytes. The
// chip encrypts data on its way, a management frame is encrypted here
uint32_t ccmp_seal(uint8_t *f, uint32_t n);
// opened: the MAC did it with the key of this number, and the number of the frame is left to look at; 0 = it did not.
// Returns the bytes of the content, which begins CCMP_HEAD after the header (24 bytes, or 26 with a traffic class), or -1.
// The numbers must rise within a traffic class, so frames of an aggregate come here in their order, after ../wifi/block.h
int ccmp_open(uint8_t *f, uint32_t bytes, uint32_t opened);
// The same as an access point, for a station or for EVERYBODY of mac.h. They are also the numbers of the keys in the MAC. ccmp_forget() first
enum { CCMP_GROUP_PLACE = 1 };  // what a frame to everybody says about its key
void ccmp_station_key(uint32_t who, const uint8_t key[16]);  // a new one
uint32_t ccmp_seal_for(uint32_t who, uint8_t *f, uint32_t n);
int ccmp_open_from(uint32_t who, uint8_t *f, uint32_t bytes, uint32_t opened);
uint64_t ccmp_sent(uint32_t who);  // the number of the last frame to them

bool ccmp_heard(void);  // the access point has used a key of CCMP_PAIR
bool ccmp_before(void);  // the last frame for us came with the one before the newest
// true: ccmp_seal() takes the key before the newest. The access point has no other if it did not get our last message about
// keys. Returns false if that key is over, as the access point has used the newest. false: the newest again
bool ccmp_answer(bool before);
