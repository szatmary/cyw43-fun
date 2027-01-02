// wmac.c inside of a chip program that has the rest of the work too, see firmware/wifi. Its CYW_CALL()s are plain
// functions then, and only mac_poll() may run in an interrupt, and of the others only during mac_send()
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "frame.h"

// Who gets a frame, or sent it, as an access point: a station with this number, all of them, or none of ours
enum { STATIONS = 4, EVERYBODY = STATIONS, NOBODY, RECEIVERS };

extern wmac_count_t count;
int start(const uint8_t address[6]);
int tune(uint32_t channel);
void slot(bool is_short);
void join(const uint8_t address[6], uint32_t rates);
// For the frames between the access point and us. number: 1 to 255, another one for every key; 0 = no key. While there is
// one from before, too, the MAC tries both in turns to open frames, until one is good
enum { KEY, KEY_BEFORE, MAC_KEYS };
void key(uint32_t which, const uint8_t k[16], uint32_t number);
void key_to_send(uint32_t which);        // for the next frames of mac_send()
bool mac_full(void);                     // no place for one more frame to send
uint32_t mac_waiting(void);              // frames that are not sent yet
bool mac_send(const uint8_t *f, uint32_t bytes, bool fast);  // puts it into the queue, see wmac.c
// The same for one frame at a time, and mac_fate() tells what became of it: acknowledged, or sent if it was for everybody
typedef enum { MAC_ON_ITS_WAY, MAC_ARRIVED, MAC_LOST } mac_fate_t;
bool mac_send_watched(const uint8_t *f, uint32_t bytes, bool fast);  // false also while the last one is on its way
mac_fate_t mac_fate(void);
// Frames between stations with no access point between them, as ESP-NOW has them: the action frames of everybody are taken as well,
// for us or for all, and those for us are acknowledged. The program sees who sent them
void mac_strangers(bool on);
void mac_poll(void);
bool mac_calibrate(void);  // now and then, see cyw_power_keep(). Not while mac_poll() can interrupt it. false = not now, a
                           // frame is on air or the receiver off
// No network is wanted: the receiver is off and Bluetooth has the antenna, but for the frames that still wait to be sent
void mac_rest(bool on);
// Sleep between beacons, doze.h. It begins when a frame with SLEEPS was acknowledged, and ends with one without
void mac_doze(uint32_t number, uint32_t interval);  // see doze_begin(); join() and tune() end it
void mac_doze_group(bool more);  // see doze_group()
doze_wish_t mac_doze_wish(void);
bool mac_asleep(void);  // the access point has heard that we sleep

// As an access point, with CYW_NET_AP. It answers the frames of everybody that are for us, sends the beacon by itself, and keeps the
// frames of stations that sleep, see queue.h. key() sets the key of a station then, 0 to STATIONS - 1, or of EVERYBODY, and mac_send()
// finds the right one by the address. f: the beacon from the frame control on. Its time, its number, and the two bytes at `tim` that
// say who has to fetch something are filled in. bytes 0 = no access point any more. Everybody is forgotten, and so are all frames
void mac_serve(const uint8_t *f, uint32_t bytes, uint32_t tim);
void mac_station(uint32_t who, const uint8_t address[6]);  // another one, without a key. Zeros = nobody
uint32_t mac_seen(uint32_t who);  // the last sign of life, us
uint64_t mac_clock(void);         // as in the beacon, us

// The program has these two. They run where mac_poll() does
wmac_frame_t *mac_place(void);    // for a frame, NULL = no room. wmac.c has one of them at most
void mac_take(wmac_frame_t *m);   // it is complete
