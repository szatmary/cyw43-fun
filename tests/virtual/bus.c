// SPDX-License-Identifier: MIT
// The chip as the Pico sees it over the bus: pico/bus/cyw_host.c gives its jobs for the PIO program to vb_bus(), and here are the
// other end of the wire, the registers it uses, and the RAM. A word is read or written at once, and between two of them
// the chip goes on.
#include "board.h"
#include <sanitizer/asan_interface.h>
#include <string.h>
#include "cyw/box.h"
#include "cyw/regs.h"

enum { HELLO = (int)0xFEEDBEAD, CLOCKS = 0xc0, INTERRUPT_ENABLE = 6, FROM_F1 = 0x2000, REGISTERS = 64, CHIP_ID = 43439, WORD_NS = 600 };
enum { F0, F1 };

uint8_t vb_ram[CYW_RAM_BYTES] __attribute__((aligned(8)));
static uint8_t bus[32];     // registers of the bus itself
static bool wide;           // it has 32-bit words. Before, the halves of each one are changed over
static uint32_t window;
static struct {
    uint32_t address, value;
} registers[REGISTERS];

static uint32_t swap_halves(uint32_t v) {
    return (v >> 8 & 0x00ff00ff) | (v & 0x00ff00ff) << 8;
}

// ---- Inside of the chip --------------------------------------------------------------------------

static uint32_t *reg(uint32_t address) {
    int i = 0;
    while (registers[i].address && registers[i].address != address)
        if (++i == REGISTERS)
            vb_fail("more registers than the bus has here");
    registers[i].address = address;
    return &registers[i].value;
}

// With build.py --sanitize: between two variables of the chip, or in memory that vb_chip_unused() has got
static bool nobodys(const void *p) {
#if __has_feature(address_sanitizer)
    return __asan_address_is_poisoned(p);
#else
    return false;
#endif
}

uint32_t *vb_chip_ram(uint32_t address) {
    if (address & 3 || address >= CYW_RAM_BYTES)
        vb_fail("address 0x%x of the chip is used", address);
    bool program = address >= VB_PROGRAM && address < VB_PROGRAM + vb_chip.bytes;
    uint32_t *p = (uint32_t *)(program ? vb_chip.data + address - VB_PROGRAM : vb_ram + address);
    if (nobodys(p))
        vb_fail("address 0x%x of the chip is used, which belongs to no variable or to a block that nobody has", address);
    return p;
}

// A word can end after its variable
#define WHOLE_WORDS __attribute__((no_sanitize("address")))

WHOLE_WORDS static uint32_t chip_read(uint32_t address) {
    if (address == CC_CHIP_ID)
        return CHIP_ID;
    return address >> 24 ? *reg(address) : *(volatile uint32_t *)vb_chip_ram(address);
}

WHOLE_WORDS static void chip_write(uint32_t address, uint32_t v) {
    if (!(address >> 24)) {
        *(volatile uint32_t *)vb_chip_ram(address) = v;
        return;
    }
    uint32_t *r = reg(address);
    if (address == SDIO_HOST_STATUS) {
        *r &= ~v;
        return;
    }
    if (address == SDIO_MAILBOX)
        vb_chip_ring();
    bool starts = address == CM3_WRAP + AI_IOCTRL && *r == 3 && v == 1 && !*reg(CM3_WRAP + AI_RESETCTRL);
    *r = v;
    if (address == CM3_WRAP + AI_RESETCTRL && v)
        vb_chip_halt();
    if (starts)
        vb_chip_start();
}

void vb_bus_signal(void) {
    *reg(SDIO_HOST_STATUS) |= SDIO_HOST_STATUS_NOTIFY_M;
}

bool vb_bus_pin_high(void) {
    return (bus[INTERRUPT_ENABLE] | bus[INTERRUPT_ENABLE + 1] << 8) & FROM_F1 && *reg(SDIO_HOST_STATUS) & *reg(SDIO_HOST_MASK);
}

void vb_bus_power(bool on) {
    vb_chip_halt();
    memset(bus, 0, sizeof bus);
    memset(registers, 0, sizeof registers);
    wide = false;
    window = 0;
}

// ---- The wire ------------------------------------------------------------------------------------

static uint32_t read_small(uint32_t function, uint32_t address) {
    if (function == F1)
        return address == 0x1000e ? CLOCKS : chip_read(window | (address & 0x7fff));
    uint32_t v = address == 0x14 ? (uint32_t)HELLO : address == 4 ? 0 : bus[address & 31];
    return wide ? v : swap_halves(v);
}

static void write_small(uint32_t function, uint32_t address, uint32_t v, uint32_t bytes) {
    if (function == F0 && !address)
        wide = true;
    else if (function == F0)
        for (uint32_t i = 0; i < bytes; i++)
            bus[(address + i) & 31] = v >> 8 * i;
    else if (address >= 0x1000a && address <= 0x1000c) {
        uint32_t shift = 8 * (address - 0x1000a) + 8;
        window = (window & ~(0xffu << shift)) | (v & 0xff) << shift;
    } else if (address < 0x10000)
        chip_write(window | (address & 0x7fff), v);
}

void vb_bus(const uint32_t *job, uint32_t words, uint32_t *to) {
    for (const uint32_t *end = job + words; job < end;) {
        uint32_t sizes = __builtin_bswap32(*job++), out = ((sizes >> 16) + 1) / 32 - 1, in = (sizes & 0xffff) / 32;
        uint32_t command = wide ? *job++ : swap_halves(*job++);
        uint32_t function = command >> 28 & 3, address = command >> 11 & 0x1ffff, bytes = command & 0x7ff;
        bool many = function == F1 && address >> 15 == 1;  // words of the inside
        address &= many ? 0x7fff : 0x1ffff;
        if (bytes > 64 || (many && (address & 63) + bytes > 64) || (bytes + 3) / 4 != (in ? in : out) || !in == !(command >> 31))
            vb_fail("a wrong transaction: command 0x%x, %u words out, %u in", command, out, in);
        if (in && __builtin_bswap32(*job++) != (function == F1 ? bus[0x1d] * 8u : 0))
            vb_fail("a wrong pause before the data that is read");
        for (uint32_t i = 0; i < in; i++) {
            vb_work(WORD_NS);
            vb_step();
            *to++ = many ? chip_read(window | (address + 4 * i)) : read_small(function, address);
        }
        for (uint32_t i = 0; i < out; i++) {
            vb_work(WORD_NS);
            vb_step();
            if (many)
                chip_write(window | (address + 4 * i), *job++);
            else
                write_small(function, address, wide ? *job : swap_halves(*job), bytes), job++;
        }
    }
}
