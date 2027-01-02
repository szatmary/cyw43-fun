// SPDX-License-Identifier: MIT
// The MAC of the chip, as far as firmware/radio/wmac.c, cyw_rx.c and cyw_ccmp.c use it: registers, shared memory, sample memory,
// the DMA for received frames, AES, and one channel on which the frames of ../virtual/air.h take their time. See docs/registers.md.
//
// It knows nothing of its own accord: at each access and each interrupt of the chip play() brings everything up to the time of the chip. The times
// below are measured on boards, or as the comments in wmac.c have them. Not known, and only assumed here: a frame that begins
// before the last one was dropped is lost.
//
// An acknowledgement must be there 42 us after our frame, and the real air needs longer to say if there is one. So the clocks of the
// board stand still until it has said so.
#include "board.h"
#define MAC_AES_OF_TEST
#include "mac_ccm.h"
#include <CommonCrypto/CommonCryptor.h>
#include "cyw/regs.h"

#define US * 1000ull  // all times are in ns
enum {
    ACCESS = 150,                   // a register, at 96 MHz
    HEAD = 6,                       // the PLCP header
    CHECKSUM = 4,
    ACK = 0xd4, CTS = 0xc4, ACK_BYTES = 10,
    CALM = 34, SLOT = 9, SLOTS = 16,  // us, the access point waits so long before a frame, and some slots more
    ANSWER_MOST = 25,               // us after the end of a frame its answer may begin
    AES_READY = 3,                  // us after its start, before that the frame that is sent gets spoiled
    LIMIT_US = 5000000,             // the air must answer in this time
    TO_AIR = 0x100, TO_DMA = 0x8300, OPEN_TO_DMA = 0x8770, SEAL_TO_AIR = 0x1170,  // MAC_CRYPTO
    NUMBER_AT = HEAD + MAC_HEAD, CCMP = 0x110, AES_ON = 0x305, AES_MISSED = 3,
    BEHIND = 27,                    // bytes, MAC_RX_BYTES with OFDM
    DMA_FROM = 54, AES_MOST = 182,  // bytes that are there when the DMA is told of a frame, and when the AES begins: see docs/registers.md
    SAMPLES = 32768, SHARED = 4096, WAITING = 256,
};
static const uint64_t never = UINT64_MAX;

uint8_t vb_registers[VB_REGISTERS] __attribute__((aligned(8)));
static uint8_t samples[SAMPLES], shared[SHARED] __attribute__((aligned(4)));
static uint32_t channel;  // 0 = off
static bool deaf;         // the receiver is off
static int power;
static air_t waiting[WAITING];  // what came over the air, the receiver has not seen it
static uint32_t waiting_in, waiting_out;
static uint64_t pause;     // before the next of them begins
static uint64_t noticed;   // when the first of them came
static uint64_t free_at;   // the end of the last frame on the channel, or of one that is there

typedef struct {
    uint8_t kind;   // MAC_TX_RATE, 0 = 1 Mb/s, 1 = OFDM
    uint32_t mbit;
    uint32_t bytes;  // with the checksum, from the PLCP header
} plcp_t;

static struct {  // the last frame that came
    uint8_t data[HEAD + AIR_MOST + CHECKSUM];
    uint32_t bytes;
    bool ofdm;
    int8_t dbm;
    uint64_t begins, ends;
    uint64_t shows, hides;   // MAC_RX_STATUS
    uint32_t mbit;
    uint64_t content, full;  // the first byte after the header, the last one
    uint64_t proved;         // the AES is through with it
    bool asks;               // for an acknowledgement, and there was none yet
    uint32_t number;
    uint8_t fault;
    bool stored, dropped, streams;  // as MAC_RX_QUEUE says. streams: to the DMA
    uint32_t there;          // bytes in the shared memory
    bool opened;             // the AES has done its work
} rx;

static struct {  // the frame that is sent
    uint8_t data[HEAD + AIR_MOST + CHECKSUM];
    uint32_t bytes;
    bool loaded;
    bool pending, listens;  // it shall begin
    uint64_t told;          // since then
    uint64_t begins, ends, on_air_until;
    bool asks;              // for an acknowledgement
    bool answered, heard;   // by the air
    uint32_t number;
} tx;

static struct {
    uint32_t left;  // slots
    uint64_t from;
} backoff;

static struct {
    uint8_t key[16];
    uint32_t words;  // of it
    bool on, ofdm, late;
    uint64_t since;
} aes;

static struct {
    uint32_t at;     // the descriptor, an address of the chip
    uint32_t has[4];  // the same, which it has read: as soon as there is one, and not again when the frame comes
    bool knows;
    uint64_t ready;  // when the frame is in the RAM
    uint32_t bytes;
} dma = {.ready = UINT64_MAX};

static uint16_t *reg16(uint32_t address) {
    return (uint16_t *)(vb_registers + address - MAC_BASE);
}

static uint32_t *reg32(uint32_t address) {
    return (uint32_t *)(vb_registers + address - MAC_BASE);
}

// ---- What is on air ------------------------------------------------------------------------------

static const struct {
    uint8_t code, mbit;
} ofdm_rates[] = {{11, 6}, {15, 9}, {10, 12}, {14, 18}, {9, 24}, {13, 36}, {8, 48}, {12, 54}};

static plcp_t read_plcp(const uint8_t *p, bool ofdm) {
    if (!ofdm)
        return (plcp_t){0, 1, (p[2] | p[3] << 8) / 8};
    uint32_t v = p[0] | p[1] << 8 | p[2] << 16;
    for (uint32_t i = 0; i < 8; i++)
        if (ofdm_rates[i].code == (v & 15) && !(__builtin_popcount(v) & 1))
            return (plcp_t){1, ofdm_rates[i].mbit, v >> 5 & 0xfff};
    vb_fail("a PLCP header that is wrong: %06x", v);
}

static void write_plcp(uint8_t *p, plcp_t h) {
    memset(p, 0, HEAD);
    if (h.kind) {
        uint32_t v = h.bytes << 5;
        for (uint32_t i = 0; i < 8; i++)
            if (ofdm_rates[i].mbit == h.mbit)
                v |= ofdm_rates[i].code;
        v |= (__builtin_popcount(v) & 1) << 17;
        memcpy(p, &v, 3);
    } else
        p[0] = 10, p[1] = 4, p[2] = 8 * h.bytes, p[3] = 8 * h.bytes >> 8;
}

static uint64_t air_time(plcp_t h) {
    return (h.kind ? 20 + (16 + 8 * h.bytes + 6 + 4 * h.mbit - 1) / (4 * h.mbit) * 4 : 192 + 8 * h.bytes) US;
}

static uint32_t checksum(const uint8_t *p, uint32_t bytes) {
    uint32_t c = ~0u;
    while (bytes--) {
        c ^= *p++;
        for (int k = 0; k < 8; k++)
            c = c >> 1 ^ (c & 1 ? 0xedb88320u : 0);
    }
    return ~c;
}

static uint64_t backoff_over(void) {
    uint64_t calm = free_at + (*reg16(MAC_EIFS) / 8 + 8) US;
    return (calm > backoff.from ? calm : backoff.from) + backoff.left * ((*reg16(MAC_SLOT) - 510) US);
}

static uint32_t backoff_left(uint64_t now) {
    uint64_t over = backoff_over(), slot = (*reg16(MAC_SLOT) - 510) US, left = over > now ? (over - now + slot - 1) / slot : 0;
    return left < backoff.left ? left : backoff.left;
}

static void occupy(uint64_t from, uint64_t until) {  // the channel
    backoff.left = backoff_left(from);
    backoff.from = until;
    free_at = until;
}

// ---- AES -----------------------------------------------------------------------------------------

void mac_aes_key(mac_aes_t *k, const uint8_t key[16]) {
    memcpy(k->schedule, key, 16);
}

void mac_aes(const mac_aes_t *k, uint8_t *block) {
    static CCCryptorRef cipher;
    static uint8_t has[16];
    size_t n;
    if (!cipher || memcmp(has, k->schedule, 16)) {
        if (cipher)
            CCCryptorRelease(cipher);
        memcpy(has, k->schedule, 16);
        if (CCCryptorCreate(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode, has, 16, NULL, &cipher))
            vb_fail("AES");
    }
    if (CCCryptorUpdate(cipher, block, 16, block, 16, &n) || n != 16)
        vb_fail("AES");
}

// f: the frame with header, number and place for the proof
static bool run_aes(uint8_t *f, uint32_t bytes, bool encrypt) {
    mac_aes_t k;
    if (*reg16(MAC_AES_MODE) != CCMP || *reg16(MAC_AES_NUMBER_AT) != NUMBER_AT || aes.words != 8)
        vb_fail("the AES of the MAC is not set up");
    mac_aes_key(&k, aes.key);
    return mac_ccm(&k, f, bytes - MAC_HEAD - MAC_NUMBER - MAC_PROOF, encrypt);
}

// ---- Receiver ------------------------------------------------------------------------------------

static uint32_t received(uint64_t now) {  // bytes, from the PLCP header
    if (rx.dropped || now < rx.content)
        return rx.dropped || now < rx.shows + 1 US ? 0 : HEAD;
    if (now >= rx.full)
        return rx.bytes;
    uint32_t n = HEAD + ((now < rx.ends ? now : rx.ends) - rx.content) * rx.mbit / 8000;  // at the speed of the air, and behind it
    n = n < rx.bytes ? n : rx.bytes;
    return now <= rx.ends ? n : n + (now - rx.ends) * (rx.bytes - n) / (rx.full - rx.ends);  // what is left comes quickly
}

// Measured on a board: if a frame ends within the last word before the limit, that word is not written, and the number of bytes says the limit
enum { WORD = 4 };

static uint32_t rx_bytes(uint64_t now) {  // as MAC_RX_BYTES says
    uint32_t n = received(now), most = *reg16(MAC_RX_MOST) - 2;
    n = !rx.stored ? n < 2 ? n : 2 : rx.streams || n + WORD <= most ? n : most;
    return rx.fault == AIR_SHRINKS && now > rx.full && n > 8 ? n - 8 : n;
}

static void store(uint64_t now) {  // what has come until now, in the shared memory
    uint32_t at = *reg16(MAC_RX_TO) * 2 + 2, most = *reg16(MAC_RX_MOST) - 2, n = received(now);
    if (!rx.stored)
        return;
    n = rx.bytes < most && rx.bytes + WORD > most ? n < most - WORD ? n : most - WORD : n < most ? n : most;
    if (at + n > SHARED)
        vb_fail("the receiver writes behind the shared memory");
    if (n > rx.there)
        memcpy(shared + at + rx.there, rx.data + rx.there, n - rx.there), rx.there = n;
}

// A frame with its PLCP header is in rx.data, and its end is known
static void begin_rx(plcp_t h, uint64_t begins) {
    bool ofdm = h.kind;
    uint64_t ends = begins + air_time(h);
    uint32_t sum = checksum(rx.data + HEAD, h.bytes - CHECKSUM);
    write_plcp(rx.data, h);
    memcpy(rx.data + HEAD + h.bytes - CHECKSUM, &sum, CHECKSUM);
    rx.bytes = HEAD + h.bytes, rx.ofdm = ofdm;
    // one that begins before the last one was dropped is lost
    rx.dropped = rx.stored;
    rx.stored = rx.streams = rx.opened = false, rx.there = 0;
    if (rx.fault == AIR_DAMAGED)
        rx.data[rx.bytes / 2] ^= 0x10;
    if (rx.fault == AIR_CUT_OFF) {  // the signal is gone after some bytes
        uint32_t n = vb_dice() % h.bytes, start = (ofdm ? 20 : 192) US;
        ends = begins + start + (ends - begins - start) * n / h.bytes;
        rx.bytes = HEAD + n;
    }
    rx.begins = begins, rx.ends = ends;
    rx.shows = begins + (ofdm ? h.mbit == 6 ? 30 US : 26 US : 144 US);
    rx.hides = ends + (ofdm ? 5500 : 2 US);
    rx.mbit = h.mbit;
    rx.content = begins + (ofdm ? 20 US + BEHIND * 8000ull / h.mbit : 192 US), rx.full = ends + (ofdm ? 9 US : 1 US);
    rx.content = rx.content < ends ? rx.content : ends;
    rx.proved = rx.hides - 900 + vb_dice() % 1800;
    occupy(begins, ends);
}

static uint64_t next_begins(uint64_t now) {  // of those that wait
    if (waiting_in == waiting_out || rx.asks || tx.asks)
        return never;
    if (!noticed)
        noticed = now, pause = (CALM + vb_dice() % SLOTS * SLOT) US;
    return noticed > free_at + pause ? noticed : free_at + pause;
}

static void their_frame(uint64_t at) {
    const air_t *m = &waiting[waiting_out++ % WAITING];
    plcp_t h = {m->mbit != 1, m->mbit, m->bytes + CHECKSUM};
    memcpy(rx.data + HEAD, m->data, m->bytes);
    rx.dbm = m->dbm, rx.number = m->number, rx.fault = m->fault;
    rx.asks = !memcmp(m->data + 4, vb_address(), 6);
    noticed = 0;
    begin_rx(h, at);
    if (deaf)
        rx.shows = rx.hides = at;
}

static void tell(bool acknowledged) {  // the air, about the frame that came
    rx.asks = false;
    vb_air_put(&(air_t){.kind = AIR_ANSWER, .channel = channel, .dbm = power, .number = rx.number, .acknowledged = acknowledged});
}

// By the AES, when all of it has come. Only then WRONG is set, and in the same moment AES_STATE becomes 0
static void open_frame(void) {
    rx.opened = true;
    bool ran = aes.on && aes.ofdm == rx.ofdm && !aes.late && rx.streams && rx.fault != AIR_CUT_OFF;
    bool wrong = ran && !run_aes(rx.data + HEAD, rx.bytes - HEAD - CHECKSUM, false);
    *reg16(MAC_AES_STATE) = ran ? 0 : AES_MISSED;
    *reg16(MAC_CRYPTO) = (OPEN_TO_DMA & ~MAC_CRYPTO_WRONG_M) | (wrong ? MAC_CRYPTO_WRONG_M : 0);
}

// ---- DMA -----------------------------------------------------------------------------------------

static uint8_t *ram(uint32_t address, uint32_t bytes) {
    vb_chip_ram((address + bytes - 1) & ~3u);
    return (uint8_t *)vb_chip_ram(address);
}

static void dma_look(void) {  // for a descriptor
    if (dma.knows || !(*reg32(MAC_RX_DMA) & MAC_RX_DMA_ON_M) || (dma.at & 0xffff) == (*reg32(MAC_RX_DMA_STOP) & 0xffff))
        return;
    memcpy(dma.has, ram(dma.at, 16), 16);
    dma.knows = true;
}

static void dma_begin(uint64_t now) {
    uint32_t way = *reg16(MAC_CRYPTO) | MAC_CRYPTO_WRONG_M;
    bool open = *reg32(MAC_RX_DMA) & MAC_RX_DMA_ON_M && *reg16(MAC_RX_LONG) == 2;
    if (!open || !rx.streams || (way != TO_DMA && way != OPEN_TO_DMA) || rx.fault == AIR_NO_DMA)
        return;
    if (!dma.knows)  // no room
        return;
    dma.bytes = now < rx.ends ? received(now) : rx.bytes;
    dma.ready = now + 2 US + dma.bytes * 8ull;
}

static void dma_end(void) {
    const uint32_t *d = dma.has;
    uint32_t offset = (*reg32(MAC_RX_DMA) & MAC_RX_DMA_OFFSET_M) >> MAC_RX_DMA_OFFSET_S;
    uint32_t words = *reg16(MAC_RX_HEADER_WORDS) * 2;
    if (offset + dma.bytes > d[1])
        vb_fail("a frame of %u bytes for the DMA, and its room has %u", dma.bytes, d[1]);
    uint8_t *to = ram(d[2], d[1]);
    memcpy(to, shared + *reg16(MAC_RX_HEADER) * 2, words);
    memcpy(to + offset, rx.data, dma.bytes);
    if (rx.fault == AIR_SHIFTED)
        memmove(to + offset + 4, to + offset, dma.bytes - 4);
    dma.at = d[0] >> 28 & 1 ? *reg32(MAC_RX_DMA_RING) : dma.at + 16;
    dma.ready = never, dma.knows = false;
    dma_look();
}

// ---- Transmitter ---------------------------------------------------------------------------------

static void load(void) {  // MAC_TX_MOVE
    uint32_t from = *reg16(MAC_TX_FROM) * 4, bytes = *reg16(MAC_TX_BYTES);
    if (from + bytes > SAMPLES || bytes > sizeof tx.data || bytes < HEAD + ACK_BYTES)
        vb_fail("a frame of %u bytes at %u of the sample memory", bytes, from);
    memcpy(tx.data, samples + from, bytes);
    tx.bytes = bytes, tx.loaded = true;
}

static uint64_t tx_begins(void) {
    if (!tx.pending)
        return never;
    uint64_t at = tx.told + 500;
    if (tx.listens) {
        at = at > free_at ? at : free_at;
        return backoff.left && backoff_over() > at ? backoff_over() : at;
    }
    uint64_t answer = rx.ends + (rx.ofdm ? 16 US : 10 US);
    return rx.begins < at && at < answer ? answer : at;
}

static void our_frame(uint64_t at) {
    if (deaf)
        vb_fail("a frame begins, and the receiver is off");
    static const uint8_t none[16];
    uint16_t way = *reg16(MAC_CRYPTO);
    bool ofdm = *reg16(MAC_TX_RATE) & MAC_TX_RATE_KIND_M, seals = way == SEAL_TO_AIR;
    plcp_t h = read_plcp(tx.data, ofdm);
    uint8_t *f = tx.data + HEAD;
    uint32_t bytes = tx.bytes - HEAD + (seals ? MAC_PROOF : 0);
    if (!tx.loaded || *reg16(MAC_TX_AUX) != 0xc0 || *reg16(MAC_IFS_CONTROL) != 0x0f07)
        vb_fail("the transmitter is not set up");
    if (way != TO_AIR && !seals)
        vb_fail("a frame begins, and the way from the radio to the DMA is open: %04x", way);
    if (h.bytes != bytes + CHECKSUM || bytes > AIR_MOST)
        vb_fail("a frame of %u bytes, and %u in its PLCP header", bytes + CHECKSUM, h.bytes);
    if (seals && (!aes.on || aes.ofdm != ofdm))
        vb_fail("a frame begins, and the AES is not on for it");
    if (seals && !memcmp(aes.key, none, sizeof none))  // wiped, see wpa_forget()
        vb_fail("a frame goes out that is encrypted with zeros");
    tx.pending = tx.loaded = false;
    tx.begins = at, tx.ends = at + air_time(h);
    tx.on_air_until = tx.ends - (3 + bytes % 10) US;
    occupy(tx.begins, tx.ends);
    bool spoiled = seals && at < aes.since + AES_READY US;
    if (rx.asks)
        tell((f[0] == ACK || f[0] == CTS) && !memcmp(f + 4, rx.data + HEAD + 10, 6) && at <= rx.ends + ANSWER_MOST US);
    if (f[0] == ACK)
        return;
    if (seals)
        run_aes(f, bytes, true);
    tx.asks = !(f[4] & 1) && f[0] != CTS;
    tx.answered = spoiled, tx.heard = false;
    if (spoiled)
        return;
    air_t m = {.kind = AIR_FRAME, .channel = channel, .dbm = power, .mbit = h.mbit, .number = ++tx.number, .bytes = bytes};
    memcpy(m.address, vb_address(), 6);
    memcpy(m.data, f, bytes);
    if (!vb_air_put(&m))
        tx.answered = true;
}

// Our frame is over. If it was heard, its acknowledgement begins
static void their_answer(void) {
    for (uint32_t us = 0; !tx.answered; us += vb_outside_look(100))
        if (us > LIMIT_US)
            vb_fail("the air does not answer");
    tx.asks = false;
    if (!tx.heard)
        return;
    plcp_t sent = read_plcp(tx.data, *reg16(MAC_TX_RATE) & MAC_TX_RATE_KIND_M);
    uint32_t mbit = !sent.kind ? 1 : sent.mbit >= 24 ? 24 : sent.mbit >= 12 ? 12 : 6;
    memset(rx.data + HEAD, 0, ACK_BYTES);
    rx.data[HEAD] = ACK;
    memcpy(rx.data + HEAD + 4, vb_address(), 6);
    rx.fault = 0;
    begin_rx((plcp_t){sent.kind, mbit, ACK_BYTES + CHECKSUM}, tx.ends + (sent.kind ? 15600 : 10 US));
}

// ---- Time ----------------------------------------------------------------------------------------

static void play(void) {  // all that happens until now
    uint64_t now = vb_now();
    for (;;) {
        uint64_t ours = tx_begins(), theirs = next_begins(now), answer = tx.asks ? tx.ends : never;
        uint64_t late = rx.asks ? rx.ends + (ANSWER_MOST + 1) US : never;
        uint64_t open = (*reg16(MAC_CRYPTO) | MAC_CRYPTO_WRONG_M) == OPEN_TO_DMA && aes.on && !rx.opened ? rx.proved : never;
        open = open < aes.since + 1 US ? aes.since + 1 US : open;
        uint64_t next = now + 1;
        for (int i = 0; i < 6; i++) {
            uint64_t t = (uint64_t[]){ours, theirs, answer, late, open, dma.ready}[i];
            next = t < next ? t : next;
        }
        if (next > now)
            break;
        if (next == open)
            open_frame();
        else if (next == dma.ready)
            dma_end();
        else if (next == answer)
            their_answer();
        else if (next == late)
            tell(false);
        else if (next == ours)
            our_frame(ours);
        else
            their_frame(theirs);
    }
    store(now);
}

// ---- Registers -----------------------------------------------------------------------------------

void vb_mac_read(uint32_t at) {
    uint32_t address = MAC_BASE + at;
    vb_work(ACCESS);
    play();
    uint64_t now = vb_now();
    bool signal = now >= rx.shows && now < rx.hides;
    if (address == MAC_RX_STATUS)
        *reg16(address) = (signal ? MAC_RX_STATUS_SIGNAL_M : 0) | (now >= rx.shows + 1 US && rx.fault != AIR_HEADLESS ? MAC_RX_STATUS_HEADER_M : 0);
    else if (address == MAC_RX_BYTES)
        *reg16(address) = rx_bytes(now);
    else if (address == MAC_RX_RSSI)
        *reg16(address) = (uint8_t)rx.dbm;
    else if (address == MAC_MEM_DATA) {
        uint32_t a = *reg32(MAC_MEM_ADDR), word = a & 0xffff;
        if ((a >> 16 & 15) != 1 || word >= SHARED / 4)
            vb_fail("address %08x of the memory of the MAC is read", a);
        memcpy(reg32(address), shared + word * 4, 4);
        *reg32(MAC_MEM_ADDR) += a >> 25 & 1;
    } else if (address == MAC_TX_STATUS)
        *reg16(address) = now >= tx.begins && now < tx.on_air_until ? MAC_TX_STATUS_ON_AIR_M : 0;
    else if (address == MAC_BACKOFF)
        *reg16(address) = backoff_left(now);
    else if (address == MAC_RX_DMA_STATUS)
        *reg32(address) = dma.at & 0xfff;
}

static void receive_as_told(uint16_t v, uint64_t now) {  // MAC_RX_QUEUE
    if (v == 0x40)
        rx.stored = true;
    else if (v == 2 && now >= rx.hides && received(now) < DMA_FROM)
        vb_fail("the DMA is told of a frame that broke off after %u bytes. On a board it brings none any more", received(now));
    else if (v == 2)
        rx.streams = true, rx.full = rx.hides;  // on this way the last bytes are not late
    else if (v == 1)
        dma_begin(now);
    else if (v == 0x14 && dma.knows && !rx.streams)
        vb_fail("the DMA was told of a room, and the frame does not go there. It keeps that room for a later frame");
    else if (v == 0x14)
        rx.dropped = true, rx.stored = false;
    else
        vb_fail("%04x in MAC_RX_QUEUE", v);
    *reg16(MAC_RX_QUEUE) = 0;
}

void vb_mac_written(uint32_t at, uint32_t bytes) {
    uint32_t address = MAC_BASE + at;
    vb_work(ACCESS);
    uint64_t now = vb_now();
    uint16_t v = *reg16(address & ~1u);
    if (address == MAC_BACKOFF)
        backoff.left = v, backoff.from = now;
    else if (address == MAC_TX_CONTROL) {
        tx.pending = v & MAC_TX_CONTROL_START_M;
        tx.listens = v & MAC_TX_CONTROL_LISTEN_M, tx.told = now;
        if (tx.pending && !(v & MAC_TX_CONTROL_CHECKSUM_M))
            vb_fail("a frame without a checksum");
    } else if (address == MAC_TX_MOVE && v == 0x826)
        load();
    else if (address == MAC_RX_QUEUE)
        receive_as_told(v, now);
    else if (address == MAC_SAMPLE_DATA) {
        uint32_t *to = reg32(MAC_SAMPLE_ADDR);
        if (*to > SAMPLES - 4 || *to & 3)
            vb_fail("address %u of the sample memory is written", *to);
        memcpy(samples + *to, reg32(address), 4);
        *to += 4;
    } else if (address == MAC_MEM_DATA) {
        uint32_t a = *reg32(MAC_MEM_ADDR), word = a & 0xffff;
        if ((a >> 16 & 15) != 1 || word >= SHARED / 4)
            vb_fail("address %08x of the memory of the MAC is written", a);
        memcpy(shared + word * 4, reg32(address), 4);
        *reg32(MAC_MEM_ADDR) += a >> 24 & 1;
    } else if (address == MAC_CRYPTO)
        *reg16(address) = v & ~MAC_CRYPTO_WRONG_M;  // writing clears it
    else if (address == MAC_KEY_AT)
        aes.words = v;
    else if (address == MAC_KEY) {
        if (aes.words >= 8)
            vb_fail("a key with more than 8 words");
        memcpy(aes.key + 2 * aes.words++, &v, 2);
    } else if (address == MAC_AES_CONTROL) {
        aes.on = (v & ~MAC_AES_CONTROL_OFDM_M) == AES_ON, aes.ofdm = v & MAC_AES_CONTROL_OFDM_M, aes.since = now, aes.late = received(now) >= AES_MOST;
        *reg16(MAC_AES_STATE) = aes.on ? AES_MISSED : *reg16(MAC_AES_STATE);
    } else if (address == MAC_RX_DMA)
        dma.ready = never, dma.at = *reg32(MAC_RX_DMA_RING), dma.knows = false;
    else if (address == MAC_RX_DMA_STOP)
        dma_look();
}

// ---- For the rest of the board -------------------------------------------------------------------

static void quiet(void) {  // nothing is on air, nothing waits
    uint32_t number = tx.number;
    memset(&rx, 0, sizeof rx);
    memset(&tx, 0, sizeof tx);
    rx.opened = true;
    tx.number = number;
    waiting_out = waiting_in, noticed = 0;
    free_at = vb_now();
}

void vb_mac_reset(void) {
    memset(vb_registers, 0, sizeof vb_registers);
    memset(&aes, 0, sizeof aes);
    memset(&backoff, 0, sizeof backoff);
    dma.ready = never;
    *reg16(MAC_SLOT) = 510 + 20, *reg16(MAC_EIFS) = 0xb45;  // as cyw_radio_start() does
    channel = 0, deaf = false;
    quiet();
}

void vb_mac_tune(uint32_t to, int dbm) {
    air_t m = {.kind = AIR_TUNE, .channel = to, .dbm = dbm};
    memcpy(m.address, vb_address(), 6);
    channel = to, power = dbm;
    quiet();
    vb_air_put(&m);
}

void vb_mac_receive(bool on) {
    uint64_t now = vb_now();
    if (!on && now >= rx.shows && now < rx.hides)
        vb_fail("the receiver goes off in the middle of a frame");
    if (!on && now >= rx.begins && now < rx.shows)  // that one is not noticed
        rx.shows = rx.hides = now;
    deaf = !on;
}

void vb_mac_pass(void) {
    play();
}

void vb_mac_hear(void) {
    for (;;) {
        air_t *m = &waiting[waiting_in % WAITING];
        if (waiting_in - waiting_out == WAITING)
            vb_fail("nobody listens to the radio");
        if (!vb_air_get(m))
            return;
        if (m->kind == AIR_ANSWER && tx.asks && m->number == tx.number)
            tx.answered = true, tx.heard = m->acknowledged;
        else if (m->kind == AIR_FRAME && channel && m->channel == channel)
            waiting_in++;
    }
}
