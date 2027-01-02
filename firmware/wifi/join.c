#include "join.h"
#include <string.h>
#include "ccmp.h"
#include "parts.h"
#include "protect.h"
#include "query.h"
#include "../radio/radio.h"
#include "roam.h"
#include "sae_join.h"
#include "sae_work.h"
#include "wipe.h"
#include "wpa.h"
#include "wpa_key.h"

enum { CHANNELS = 13 };
enum { SPECTRUM = 0, SWITCHES = 4 };  // an action frame: its kind, and that the channel changes
static const uint8_t none[6];

typedef struct {  // an access point, as its beacon tells
    uint8_t address[6];
    int channel, dbm;
    uint32_t basic;     // the rates that everybody must know, for radio_join()
    uint32_t interval;  // of its beacons, in 1024 us
    uint64_t clock;
    uint8_t offer[2 + 255];  // its part RSN
    uint8_t offer_more[2 + 16];  // and RSNX, 0 bytes of content if it has none
    wpa_way_t way;  // the better one of those that it offers
} point_t;
static point_t home, found;  // ours, and the best one of the search
static point_t old;          // where we come from, and go back to if the new one does not prove the password

int join_channel, join_dbm;
uint32_t join_times;
static enum { OFF, SEARCH, MAKE_KEY, WAIT_SAE, WAIT_AUTH, WAIT_JOIN, WAIT_KEYS, UP } state;
static uint32_t since, last_beacon, last_packet;  // us. The packet was from the access point, with a good proof
enum { GONE_US = 5000000 };          // without one of them for so long
static bool misfit;                  // the last frame for us did not open, or only with the key before the newest
static uint32_t misfit_since;        // us
static char name[33];
static char password[65];   // for WPA3 and until `key` is made. It stays here as long as we are in the network, for the next join
static uint8_t key[32];     // of a WPA2 network, made of name and password
static bool key_made;
static bool finished;       // the user gave the key of WPA2 and not the password, so it can not be WPA3
static wpa_key_t work;
static char strong[33];     // a network that we have joined with WPA3: never again with WPA2, until the board starts again
static uint32_t come_back;  // the access point wants the request to join once more after so long, us. 0 = no
static uint8_t me[6];
bool join_unfit;
static uint32_t looked;         // when the last channel was set, us
// On a channel we ask who is there, and the answers come within ANSWERS_US. On 12 and 13 we only listen, for one interval of
// beacons and a little more, as not every country allows to send there
enum { ASK_CHANNELS = 11, ANSWERS_US = 30000, LISTEN_US = 110000 };
enum { QUIET_US = 100000 };     // without a packet for so long, then we sleep between the beacons
static uint32_t traffic;        // the last packet to or from us, or when we told that we sleep or are awake, us
static uint32_t number, old_number;  // ours at the access point, and at the old one
static uint32_t keys;           // the set of keys in use, see wpa_select()
// On the way to another access point of the network, or to ours once more, as it has forgotten us. IP knows nothing of it
static enum { STAYS, MOVES, AGAIN } moving;
// While joined and a search goes on: on our channel, telling the access point that we sleep, or on another channel
static enum { HOME, LEAVING, AWAY } place;
static uint32_t place_since;    // us
static uint32_t visited;        // the channel
static bool forced;             // we said that we sleep only to leave, and say that we are awake when we are back
static bool deaf;               // the access point did not acknowledge that: nothing waits there for us
static bool heard_home;         // a beacon of ours since we are back. It tells what waits
static uint32_t lost_seen;      // radio_lost() at the last look
// An access point that we move to has so long to answer, and to prove the password. Ours waits meanwhile
enum { ANSWER_US = 500000, KEYS_US = 3000000, MOVE_ANSWER_US = 200000, MOVE_KEYS_US = 1000000 };
// The access point goes to another channel and says so before, in its beacons and in a frame of its own (802.11h). We follow at
// the time that it names, and join nothing again. Anybody can send such a beacon. So on the new channel we send nothing until a
// beacon of it came, then it must acknowledge a frame of ours, and else we go back and believe no such news for a while
static struct {
    bool on;
    uint32_t channel, since, us;  // where to, and when: so long after `since`
} change;
static uint32_t came_from;      // the channel before, while the new one is not proved. 0 = none
static enum { LISTENS, TELLS, WAITS } proof;  // for a beacon there, with a frame of ours, for the acknowledgement of it
static uint32_t proof_since, proof_lost;      // us, and radio_lost() when our frame went into the queue
static bool wary;               // the news was wrong
static uint32_t wary_since;     // us
enum { EARLY_US = 20000, PROOF_US = 350000, WARY_US = 60000000 };  // there before its beacon; three beacons and a little; no news

static struct {  // to a message about keys. It waits until the queue has a place for it
    uint8_t content[SNAP + 2 + 256];
    uint32_t bytes;  // 0 = there is none
    bool hidden, new_keys;
    bool before;     // the question came with the key before the newest, and so does the answer
} answer = {.content = {0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e}};

static void go(int s) {
    state = s, since = radio_us();
    misfit = false;
    change.on = false, came_from = 0;
}

// ---- sending -----------------------------------------------------------------------------------

static uint8_t buffer[WMAC_MOST];

static void head(uint8_t *f, uint8_t type, const uint8_t to[6]) {
    memset(f, 0, HEAD);
    f[0] = type, f[1] = type == DATA ? TO_NET : 0;
    memcpy(f + 4, home.address, 6), memcpy(f + 10, me, 6), memcpy(f + 16, to, 6);
}

static uint8_t *frame(uint8_t type) {  // to the access point
    head(buffer, type, home.address);
    return buffer;
}

void join_head(uint8_t *f, const uint8_t to[6]) {
    traffic = radio_us();
    head(f, DATA, to);
}

// A management frame to the access point, encrypted, which it needs to believe it
static bool send_managed(uint8_t type, const uint8_t *content, uint32_t n) {
    uint8_t *f = frame(type);
    memcpy(f + HEAD + CCMP_HEAD, content, n);
    traffic = radio_us();
    return radio_send(f, ccmp_seal(f, n), false);
}

bool query_send(const uint8_t content[4]) {
    return send_managed(ACTION, content, 4);
}

static bool send_data(const uint8_t to[6], const uint8_t *content, uint32_t n, bool encrypt,
                      bool fast) {
    uint8_t *f = buffer;
    join_head(f, to);
    memcpy(f + HEAD + (encrypt ? CCMP_HEAD : 0), content, n);
    return radio_send(f, encrypt ? ccmp_seal(f, n) : HEAD + n, fast);
}

// ---- joining -----------------------------------------------------------------------------------

static void say_goodbye(void) {
    static const uint8_t reason[2] = {8};
    if (state == UP && home.way == WPA3)
        send_managed(BYE, reason, 2);
    else {
        uint8_t *f = frame(BYE);
        memcpy(f + HEAD, reason, 2);
        radio_send(f, HEAD + 2, false);
    }
    looked = radio_us();  // it goes out before the radio changes the channel
}

static void search(void) {
    if (state == UP || moving)
        join_link(false);
    moving = STAYS, place = HOME, forced = false;
    roam_search();
    home = found = (point_t){.dbm = -128};
    radio_join(none, 0);
    join_channel = 0, join_dbm = -128, join_unfit = false;
    answer.bytes = 0, come_back = 0;
    query_forget();
    sae_work_end();
    go(SEARCH);
}

// Tunes to a channel of a search, and asks everybody there who has our name
static void look_at(uint32_t channel, bool away) {
    uint8_t *f = buffer, *p = f + HEAD;
    if (away)
        radio_visit(channel, true);
    else
        radio_tune(channel);
    if (channel > ASK_CHANNELS)
        return;
    memset(f, 0, HEAD);
    f[0] = SEARCHES;
    memset(f + 4, 0xff, 6), memcpy(f + 10, me, 6), memset(f + 16, 0xff, 6);
    *p++ = NAME, *p++ = strlen(name);
    memcpy(p, name, strlen(name)), p += strlen(name);
    memcpy(p, our_rates, sizeof our_rates), p += sizeof our_rates;
    radio_send(f, p - f, false);
}

static uint32_t look_us(uint32_t channel) {  // for so long
    return channel > ASK_CHANNELS ? LISTEN_US : ANSWERS_US;
}

static bool by_hash(void) {  // hash-to-element, if the access point knows it
    return home.offer_more[1] && home.offer_more[2] & RSNX_BY_HASH;
}

// What we want: our_rsn, and with WPA3 what differs there. The frames to everybody have what the access point uses, AES or TKIP
static uint32_t our_parts(uint8_t p[WPA_OURS]) {
    enum { WAY = 19, ABILITIES = 20, SAE = 8 };  // the first two: where they are in our_rsn
    memcpy(p, our_rsn, RSN_BYTES);
    p[GROUP_CIPHER] = home.offer[GROUP_CIPHER];
    if (home.way != WPA3)
        return RSN_BYTES;
    p[WAY] = SAE, p[ABILITIES] = RSN_MUST_PROTECT | RSN_CAN_PROTECT;  // the vendor firmware refuses us without the first
    if (!by_hash())
        return RSN_BYTES;
    memcpy(p + RSN_BYTES, (uint8_t[3]){RSNX, 1, RSNX_BY_HASH}, 3);
    return RSN_BYTES + 3;
}

static void ask_to_join(void) {
    uint8_t *f = frame(moving == MOVES ? ASK_AGAIN : ASK), *p = f + HEAD;
    *p++ = 0x11, *p++ = 4;  // encrypted, short slots
    *p++ = 10, *p++ = 0;
    if (moving == MOVES)  // so the new one can tell the old one
        memcpy(p, old.address, 6), p += 6;
    *p++ = NAME, *p++ = strlen(name);
    memcpy(p, name, strlen(name)), p += strlen(name);
    memcpy(p, our_rates, sizeof our_rates), p += sizeof our_rates;
    wpa_join_t j = {.way = home.way, .protects = home.way == WPA3};
    memcpy(j.ap, home.address, 6), memcpy(j.me, me, 6);
    memcpy(j.offer, home.offer, sizeof j.offer), memcpy(j.offer_more, home.offer_more, sizeof j.offer_more);
    j.ours_bytes = our_parts(j.ours);
    memcpy(p, j.ours, j.ours_bytes), p += j.ours_bytes;
    wpa_begin(&j);
    come_back = 0;
    go(WAIT_JOIN);
    radio_send(f, p - f, false);
}

static void authenticate(void) {  // WPA2: it says nothing, the keys come later
    wpa_pmk(key);
    uint8_t *f = frame(AUTH);
    memset(f + HEAD, 0, 6), f[HEAD + 2] = 1;  // open, first message
    go(WAIT_AUTH);
    radio_send(f, HEAD + 6, false);
}

bool sae_join_send(const uint8_t *content, uint32_t bytes) {
    uint8_t *f = frame(AUTH);
    memcpy(f + HEAD, content, bytes);
    return radio_send(f, HEAD + bytes, false);
}

// The way to an access point begins here, the first time and each later one, and goes on with ask_to_join() when it has answered
static void approach(const point_t *p) {
    home = *p;
    place = HOME, forced = false;
    answer.bytes = 0;
    query_forget();
    sae_work_end();
    join_channel = home.channel, join_dbm = home.dbm;
    radio_tune(home.channel);
    radio_join(home.address, home.basic);
    if (home.way == WPA3) {
        go(WAIT_SAE);
        sae_join_begin(name, password, by_hash(), me, home.address);
    } else if (key_made)
        authenticate();
    else {
        go(MAKE_KEY);
        wpa_key_start(&work, (const uint8_t *)name, strlen(name), (const uint8_t *)password, strlen(password));
    }
}

static void make_key(void) {
    if (!wpa_key_step(&work))
        return;
    for (int i = 0; i < 32; i++)
        key[i] = work.key[i / 4] >> (24 - i % 4 * 8);
    wipe(&work, sizeof work);
    key_made = true;
    authenticate();
}

// To another access point of our network, `found`. The keys of ours stay in their set
static void move(void) {
    printf("moving to channel %d, %d dBm\n", found.channel, found.dbm);
    old = home, old_number = number;
    moving = MOVES;
    wpa_select(keys ^= 1);
    approach(&found);
}

// Our access point does not know us any more, or says so: the same way once more. Anybody can say that in its name, so we do
// not search, and IP keeps what it has
static void again(void) {
    moving = AGAIN;
    approach(&home);
}

static bool say(bool sleeps) {  // to the access point, with an empty frame
    uint8_t *f = frame(EMPTY);
    f[1] = TO_NET | (sleeps ? SLEEPS : 0);
    traffic = radio_us();
    return radio_send(f, HEAD, true);
}

static void at_home(void) {
    place = HOME, place_since = radio_us();
    forced = heard_home = false;
}

// The way to an access point has ended without keys. After a move the old one is still there, with all that we had
static void failed(void) {
    roam_refused(home.address, radio_us());
    if (moving != MOVES) {
        search();
        return;
    }
    printf("back to channel %d\n", old.channel);
    wpa_forget();
    sae_work_end();
    moving = STAYS;
    home = old, number = old_number;
    join_channel = home.channel, join_dbm = home.dbm;
    radio_tune(home.channel);
    radio_join(home.address, home.basic);
    wpa_select(keys ^= 1);
    go(UP);
    radio_doze(number, home.interval);
    at_home();
    say(false);  // it has kept what came for us
}

static void arrived(void) {
    uint32_t now = radio_us();
    go(UP);
    last_packet = traffic = now;
    join_times++;
    radio_doze(number, home.interval);
    roam_joined(home.address, now);
    at_home();
    lost_seen = radio_lost();
    if (moving == MOVES) {  // the old one is over
        wpa_select(keys ^ 1);
        wpa_forget();
        wpa_select(keys);
    }
    if (home.way == WPA3)
        memcpy(strong, name, sizeof strong);
    printf("%s with %s on channel %d, %d dBm\n", moving == MOVES ? "moved" : "joined", home.way == WPA3 ? "WPA3" : "WPA2", join_channel,
           join_dbm);
    if (moving == STAYS)
        join_link(true);
    else if (moving == MOVES)
        join_moved();
    moving = STAYS;
}

// The new key comes after it in the queue: until then the access point has only the one before
static void send_answer(void) {
    if (!answer.bytes || place != HOME)  // on the way to another channel nothing may tell that we are awake
        return;
    if (!ccmp_answer(answer.before)) {  // the access point has the newest key, so it needs no answer any more
        answer.bytes = 0;
        return;
    }
    bool sent = send_data(home.address, answer.content, answer.bytes, answer.hidden, false);  // as it asked: without encryption it may have no keys yet
    ccmp_answer(false);
    if (!sent)
        return;
    answer.bytes = 0;
    if (!answer.new_keys)
        return;
    wpa_install();
    if (state == WAIT_KEYS)
        arrived();
}

static void about_keys(const uint8_t *in, uint32_t bytes, bool hidden) {
    bool new_keys;
    int n = wpa_message(in, bytes, hidden, answer.content + SNAP + 2, &new_keys);
    if (!n)
        return;
    answer.bytes = SNAP + 2 + n, answer.hidden = hidden, answer.new_keys = new_keys;
    answer.before = hidden && ccmp_before();
    misfit = false;  // it is at work on the keys
    send_answer();
}

// The ways of an access point that we take. WPA3 is there only with protected management frames and AES for everything
static bool way_to(const uint8_t *security, wpa_way_t *way) {
    uint32_t offers = security ? rsn_offers(security + 2, security[1]) : 0;
    bool sae_fits = offers & OFFERS_WPA3 && offers & OFFERS_PROTECTION && security[GROUP_CIPHER] == AES;
    *way = sae_fits && !finished ? WPA3 : WPA2;
    return *way == WPA3 || (offers & OFFERS_WPA2 && (finished || strcmp(name, strong)));
}

// The access point seems not to know us any more. With WPA3 that is only true if it does not answer encrypted either: everybody can
// send a beacon, or frames that do not open. Else we join it once more
static void lost(const char *why) {
    printf("%s\n", why);
    if (home.way == WPA3)
        query_begin();
    else
        again();
}

// count: so many beacons from now on, the last of them is on the new channel. base: when the beacon before this news came
static void announced(uint32_t channel, uint32_t count, uint32_t base) {
    if (wary || state != UP || channel < 1 || channel > CHANNELS || channel == (uint32_t)home.channel)
        return;
    uint32_t interval = home.interval * 1024, beacons = interval ? (radio_us() - base) / interval + count : 0;
    change.on = true, change.channel = channel, change.since = base;
    change.us = beacons ? beacons * interval - EARLY_US : 0;
}

static void follow(uint32_t channel, bool heard) {  // heard: a beacon of it came there
    printf("the access point goes to channel %u\n", (unsigned)channel);
    came_from = home.channel;
    home.channel = join_channel = channel;
    change.on = false;
    radio_visit(channel, false);
    at_home();
    proof = heard ? TELLS : LISTENS, proof_since = radio_us();
}

static void prove(void) {
    uint32_t now = radio_us();
    if (proof == LISTENS && heard_home)
        proof = TELLS;
    if (proof == TELLS && say(false))
        proof = WAITS, proof_lost = radio_lost();
    bool answered = proof == WAITS && !radio_waiting();
    if (answered && radio_lost() == proof_lost)
        came_from = 0;
    else if (answered || (proof == LISTENS && now - proof_since > PROOF_US)) {
        printf("it is not there, back to channel %u\n", (unsigned)came_from);
        home.channel = join_channel = came_from;
        came_from = 0;
        radio_visit(home.channel, false);
        at_home();
        wary = true, wary_since = now;
    }
}

// channel: where it says to be, 0 = it does not say. to, count: the news of another channel, to = 0: none
static void our_beacon(const wmac_frame_t *m, uint64_t clock, uint32_t channel, uint32_t to, uint32_t count) {
    if (channel && channel != (uint32_t)home.channel) {  // silent here, and found there in a search: the news did not reach us
        if (place == AWAY && channel == visited && !wary)
            follow(channel, true);
        return;
    }
    if (place == AWAY || m->data[0] != BEACON)  // heard from a channel next to its own; an answer to our question
        return;
    bool now = m->data[HEAD + 11] & 4, anew = state == UP && clock < home.clock;
    last_beacon = radio_us();
    home.clock = clock;
    heard_home = true;
    roam_beacon(m->dbm, last_beacon);
    static int short_slots = -1;
    if (now != short_slots) {
        short_slots = now;
        radio_slot(now);
    }
    if (to)
        announced(to, count, last_beacon);
    else
        change.on = false;
    if (anew)
        lost("the access point has started again");
}

// The same news in a frame of its own, between two beacons. p: after the two bytes that say so
static void switch_told(const uint8_t *p, uint32_t n) {
    if (n >= 5 && p[0] == SWITCH && p[1] == 3)
        announced(p[3], p[4], last_beacon);
}

// A beacon, or the answer to our question who is there, which says the same
static void beacon(const wmac_frame_t *m) {
    const uint8_t *p = m->data + HEAD + 12, *end = m->data + m->bytes, *security = NULL, *more = NULL;
    bool ours = false, of_home = state != SEARCH && !memcmp(m->data + 10, home.address, 6);
    int channel = 0, to = 0, count = 0;
    uint32_t rates = 0;
    uint64_t clock;
    if (p > end)
        return;
    memcpy(&clock, m->data + HEAD, 8);
    if (state != SEARCH && place != AWAY && !of_home)  // still from a search
        return;
    for (; p + 2 <= end && p + 2 + p[1] <= end; p += 2 + p[1])
        if (p[0] == NAME)
            ours = p[1] == strlen(name) && !memcmp(p + 2, name, p[1]);
        else if (p[0] == CHANNEL && p[1] == 1)
            channel = p[2];
        else if (p[0] == SWITCH && p[1] == 3)
            to = p[3], count = p[4];
        else if (p[0] == SWITCH_MORE && p[1] == 4)
            to = p[4], count = p[5];
        else if (p[0] == RATES || p[0] == MORE_RATES)
            for (int i = 2; i < 2 + p[1]; i++)  // in 500 kb/s, the highest bit: everybody must know it
                rates |= p[i] == (0x80 | 12) ? 1 : p[i] == (0x80 | 24) ? 2 : p[i] == (0x80 | 48) ? 4 : 0;
        else if (p[0] == RSN)
            security = p;
        else if (p[0] == RSNX && p[1] <= sizeof found.offer_more - 2)
            more = p;
    if (of_home) {
        our_beacon(m, clock, channel, to, count);
        return;
    }
    if (!ours || channel < 1 || channel > CHANNELS)
        return;
    point_t one = {.channel = channel, .dbm = m->dbm, .basic = rates, .clock = clock,
                     .interval = m->data[HEAD + 8] | m->data[HEAD + 9] << 8};
    if (!way_to(security, &one.way)) {
        if (!join_unfit)
            printf("the network is there, but not in a way that we take\n");
        join_unfit = true;
        return;
    }
    // Not joined: one with WPA3 before any with WPA2, which could be forged to get at the password. Then the stronger signal
    bool other_way = state == SEARCH && found.channel && one.way != found.way;
    if (other_way && one.way != WPA3)
        return;
    if (other_way)
        roam_search();  // those before it do not count any more
    if (roam_heard(m->data + 10, channel, m->dbm, radio_us())) {
        found = one;
        memcpy(found.address, m->data + 10, 6), memcpy(found.offer, security, 2 + security[1]);
        if (more)
            memcpy(found.offer_more, more, 2 + more[1]);
        if (state == SEARCH)
            join_channel = channel, join_dbm = m->dbm;
    }
}

// The access point keeps what comes for us while we sleep, and its beacons say so. Each other frame of ours tells it that we are awake
static void doze(void) {
    doze_wish_t wish = radio_doze_wish();
    if (wish == DOZE_NOTHING || (wish == DOZE_SLEEP && radio_us() - traffic < QUIET_US))
        return;
    say(wish == DOZE_SLEEP);
}

static void visit(void) {
    look_at(visited, true);
    place = AWAY, place_since = radio_us();
}

// Joined. If roam.h wants to know what else is there, we look at one other channel at a time. The access point is told before
// that we sleep, so it keeps what comes for us, and between two channels its beacon tells what it has kept
static void stay(void) {
    uint32_t now = radio_us(), lost = radio_lost();
    roam_lost(lost - lost_seen, now);
    lost_seen = lost;
    if (place == AWAY) {
        if (radio_waiting())  // on a full channel our question waits, and the answers come after it
            place_since = now;
        if (now - place_since < look_us(visited))
            return;
        bool tell = forced && !deaf;
        radio_visit(home.channel, false);
        at_home();
        if (tell)
            say(false);
        return;
    }
    if (place == LEAVING) {
        if (radio_waiting())  // nothing new comes behind it, see join_ready()
            return;
        if (!forced && !deaf && !radio_asleep()) {
            forced = say(true);
            return;
        }
        deaf = !radio_asleep();  // our frame is through, or given up
        if (deaf)
            roam_silent(now);
        visit();
        return;
    }
    if (wary && now - wary_since > WARY_US)
        wary = false;
    if (came_from) {
        prove();
        return;
    }
    if (change.on && now - change.since >= change.us) {
        follow(change.channel, false);
        return;
    }
    bool settled = heard_home || deaf || now - place_since > 2 * home.interval * 1024;
    if (answer.bytes || radio_doze_wish() == DOZE_AWAKE || (roam_searches() && !settled)) {
        doze();
        return;
    }
    if (!roam_searches())
        deaf = false;
    switch (roam_wish(now, &visited)) {
    case ROAM_LISTEN:
        place = LEAVING;
        break;
    case ROAM_MOVE:
        move();
        break;
    case ROAM_STAY:
        doze();
    }
}

void join_step(void) {
    static int channel;
    uint32_t us = radio_us() - since;
    send_answer();
    if (state == SEARCH && radio_waiting())  // on a full channel our question waits, and the answers come after it
        looked = radio_us();
    else if (state == SEARCH && radio_us() - looked > look_us(channel)) {
        looked = radio_us();
        bool all = channel == CHANNELS;
        channel = all ? 1 : channel + 1;
        if (all && roam_found())
            approach(&found);
        else
            look_at(channel, false);
    } else if (state == MAKE_KEY) {
        make_key();
    } else if (state == WAIT_SAE) {
        sae_join_t s = sae_join_step();
        if (s == SAE_JOIN_FAILED) {
            if (moving != MOVES)  // the vendor firmware answers the next commit only after that. After a move we do not come again soon
                say_goodbye();
            failed();
        }
        if (s != SAE_JOIN_DONE)
            return;
        wpa_pmk(sae.pmk);
        sae_work_end();
        ask_to_join();
    } else if (state == WAIT_JOIN && come_back) {
        if (us > come_back)
            ask_to_join();
    } else if ((state == WAIT_AUTH || state == WAIT_JOIN) && us > (moving == MOVES ? MOVE_ANSWER_US : ANSWER_US)) {
        printf("no answer\n");
        failed();
    } else if (state == WAIT_KEYS && us > (moving == MOVES ? MOVE_KEYS_US : KEYS_US)) {
        printf("no keys, is the password right?\n");
        failed();
    } else if (state == UP && radio_us() - last_beacon > GONE_US && radio_us() - last_packet > GONE_US) {
        printf("the network is gone: last beacon %u ms ago, last packet %u ms ago\n", (unsigned)(radio_us() - last_beacon) / 1000,
               (unsigned)(radio_us() - last_packet) / 1000);
        search();
    } else if (state == UP && !query_step()) {
        printf("the access point has lost our keys\n");
        search();
    } else if (state == UP)
        stay();
}

// ---- receiving ---------------------------------------------------------------------------------

// A change of the keys can go wrong so that the two sides have different ones, and the beacons do not show it. Then frames still
// come, but none that fits
static void look_at_keys(bool fits_now) {
    if (fits_now)
        misfit = false;
    else if (!misfit)
        misfit = true, misfit_since = radio_us();
    else if (radio_us() - misfit_since > GONE_US) {
        misfit = false;
        lost("the keys do not fit any more");
    }
}

static bool got_data(wmac_frame_t *m) {
    uint8_t *f = m->data, *p = f + HEAD;
    bool hidden = f[1] & HIDDEN, to_all = f[4] & 1;
    int n = m->bytes - HEAD;
    if ((f[1] & 3) != FROM_NET || f[1] & MORE || f[22] & 15)  // pieces of a frame are not put together
        return false;
    if (hidden)
        n = ccmp_open(f, m->bytes, m->opened), p += CCMP_HEAD;
    if (hidden && n >= 0) {  // only now it is known who sent it
        last_packet = radio_us();
        if (to_all)
            radio_doze_group(f[1] & FOLLOWS);
        else
            traffic = last_packet;
    }
    bool content = n >= SNAP + 2 && !memcmp(p, snap, SNAP);
    if (content && p[6] == 0x88 && p[7] == 0x8e) {
        if (!to_all)
            about_keys(p + SNAP + 2, n - SNAP - 2, hidden);
        return false;
    }
    if (hidden && !to_all)
        look_at_keys(n >= 0 && !ccmp_before());
    if (!content)
        return false;
    return state == UP && hidden && join_packet(m, p, n);
}

static void thrown_out(const uint8_t *reason) {
    printf("thrown out, reason %d\n", reason[0] | reason[1] << 8);
    if (state == UP)
        again();
    else
        failed();
}

// With protection, once the keys are there. Without it anybody can send the same, and then we ask the access point
static void got_managed(wmac_frame_t *m) {
    uint8_t *f = m->data, *p = f + HEAD, reply[4];
    bool bye = f[0] == OUT || f[0] == BYE;
    if (f[4] & 1) {
        if (protect_proved(f, m->bytes) && bye)  // others count, too: then none before them is good any more
            thrown_out(p);
        return;
    }
    if (!(f[1] & HIDDEN)) {
        if (bye)
            query_begin();
        return;
    }
    int n = ccmp_open(f, m->bytes, 0);
    p += CCMP_HEAD;
    if (n < 0)
        return;
    last_packet = radio_us();
    if (bye && n >= 2)
        thrown_out(p);
    else if (f[0] == ACTION && n >= 2 && p[0] == SPECTRUM && p[1] == SWITCHES)
        switch_told(p + 2, n - 2);
    else if (f[0] == ACTION && query_frame(p, n, reply))
        query_send(reply);
}

// The answer to our request to join. An access point that protects management frames believes that we are still there when we have
// lost our keys. It asks us first, and tells how long that takes
static void asked(const uint8_t *p, const uint8_t *end) {
    enum { COME_BACK = 30, TIME = 3, MOST = 5000 };  // status, kind of time, and the longest one, in 1024 us
    uint32_t status = p[2] | p[3] << 8;
    if (!status) {
        number = (p[4] | p[5] << 8) & 0x3fff;
        go(WAIT_KEYS);
        return;
    }
    printf("refused, status %u\n", (unsigned)status);
    for (p += 6; status == COME_BACK && p + 2 <= end && p + 2 + p[1] <= end; p += 2 + p[1])
        if (p[0] == WAIT && p[1] == 5 && p[2] == TIME) {
            uint32_t t = p[3] | p[4] << 8 | p[5] << 16 | (uint32_t)p[6] << 24;
            come_back = (t < MOST ? t + 1 : MOST) * 1024;
        }
}

bool join_frame(wmac_frame_t *m) {
    const uint8_t *f = m->data, *p = f + HEAD;
    if (state == OFF)
        return false;
    if (f[0] == BEACON || f[0] == HERE)
        beacon(m);
    else if (f[0] == AUTH && state == WAIT_AUTH && m->bytes >= HEAD + 6) {
        if (p[2] == 2 && !p[4] && !p[5])
            ask_to_join();
    } else if (f[0] == AUTH && state == WAIT_SAE)
        sae_join_frame(p, m->bytes - HEAD);
    else if ((f[0] == ASKED || f[0] == ASKED_AGAIN) && state == WAIT_JOIN && m->bytes >= HEAD + 6)
        asked(p, f + m->bytes);
    else if (state == UP && home.way == WPA3 && (f[0] == OUT || f[0] == BYE || f[0] == ACTION))
        got_managed(m);
    else if (f[0] == ACTION && state == UP && m->bytes >= HEAD + 2 && p[0] == SPECTRUM && p[1] == SWITCHES)
        switch_told(p + 2, m->bytes - HEAD - 2);  // not protected in this network, as its beacons
    else if ((f[0] == OUT || f[0] == BYE) && state > WAIT_AUTH && m->bytes >= HEAD + 2)
        thrown_out(p);  // not while it has not answered our new request: access points say it several times, and the later ones are about the past
    else if ((f[0] & 0xcf) == DATA && state >= WAIT_KEYS)
        return got_data(m);
    return false;
}

// ---- for the user --------------------------------------------------------------------------------

void join_begin(const uint8_t address[6]) {
    memcpy(me, address, 6);
}

bool join_ready(void) {
    return state == UP && place == HOME && !answer.bytes && !came_from;
}

bool join_send(const uint8_t to[6], const uint8_t *content, uint32_t n) {
    return join_ready() && send_data(to, content, n, true, true);
}

void join_leave(void) {
    if (state > MAKE_KEY)
        say_goodbye();
    search();
    for (int both = 0; both < CCMP_SETS; both++) {
        wpa_forget();
        wpa_select(keys ^= 1);
    }
    sae_work_forget();
    wipe(password, sizeof password), wipe(key, sizeof key), wipe(&work, sizeof work);
    key_made = finished = false;
    go(OFF);
}

void join_network(const char *n, const char *secret) {
    strncpy(name, n, sizeof name - 1);
    roam_forget();
    wary = false;
    strncpy(password, secret, sizeof password - 1);
    finished = key_made = strlen(password) == 64;
    for (int i = 0; finished && i < 64; i++)
        key[i / 2] = key[i / 2] << 4 | ((password[i] & 15) + (password[i] > '9' ? 9 : 0));
    go(SEARCH);
}

bool join_busy(void) {
    return state == MAKE_KEY || (state == WAIT_SAE && sae_join_busy());
}

bool join_wanted(void) {
    return state != OFF;
}

bool join_up(void) {
    return state == UP || moving;
}
