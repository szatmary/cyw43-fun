// SPDX-License-Identifier: MIT
// What the two halves of a virtual board, the program of the chip and that of the Pico, get from it. Each half is a file of its own
// with its own variables, loaded by board.c, and neither sees the other's. See docs/tests.md.
//
// Both run in one thread. The compiler puts a call before every access to memory and into every loop, and there the board changes
// from one half to the other after a random number of them, and lets interrupts in. Each access also takes time, see STEP there:
// about what it takes in reality, but no measurement of it.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "air.h"

uint64_t vb_ns(void);  // of the half that asks, since the board was started: by what it has done, and how long it slept
uint64_t vb_us(void);
void vb_random(void *to, size_t bytes);
_Noreturn void vb_fail(const char *format, ...) __attribute__((format(printf, 1, 2)));  // the board ends: a bug

// ---- For the chip --------------------------------------------------------------------------------

extern uint8_t vb_ram[];  // all of the chip's RAM but the variables of its program, by address: mailbox, log
uint32_t vb_chip_lock(void);  // as primask
void vb_chip_unlock(uint32_t was);
void vb_chip_timer(uint32_t us, void (*handler)(void));
void vb_chip_sleep(void);
void vb_chip_signal(void);
uint8_t *vb_chip_side_stack(int number);  // its end. There are two next to the one of the main loop
// Goes on with what stopped at `to`, or with begin() on the stack that ends at `to`. Comes back when somebody changes to *from
void vb_switch_stack(void **from, void *to, void (*begin)(void));
enum { VB_REGISTERS = 0x1000 };
extern uint8_t vb_registers[VB_REGISTERS];  // of the MAC, from MAC_BASE on. An access of the chip there does what mac.c says
void vb_mac_tune(uint32_t channel, int dbm);
void vb_mac_receive(bool on);
// Memory that nobody may use until it is said to be in use again. It is filled with a8 54 .., and build.py --sanitize ends the
// board at the first access to it
void vb_chip_unused(void *memory, size_t bytes, bool unused);
enum { VB_PROGRAM = 0x400 };  // where the variables of the program begin for the Pico. Its functions have numbers from here on

// ---- For the Pico --------------------------------------------------------------------------------

typedef struct {
    uint64_t next, every;  // ns
    bool (*call)(void *);
    void *argument;
} vb_timer_t;
void vb_pico_timer(vb_timer_t *t);  // starts it
void vb_pico_sleep(uint64_t until_us);
bool vb_pico_event(uint64_t until_us);  // WFE. False = it is that late
void vb_pico_set_event(void);
void vb_watchdog(uint32_t ms);  // resets the Pico then, unless it is called again
bool vb_was_reset(void);        // by it
int vb_serial_get(void);        // -1 = nothing there
void vb_serial_put(const char *text, size_t bytes);
void vb_bus(const uint32_t *job, uint32_t words, uint32_t *to);  // as the PIO program cyw_gspi.pio gets it
void vb_bus_power(bool on);  // of the chip
void vb_bus_pin(void (*f)(void));  // an interrupt while the data pin is high
void vb_bus_pin_on(bool on);
bool vb_bus_pin_high(void);
const uint8_t *vb_address(void);  // of the board, for Wi-Fi

// ---- Between the files of the board ---------------------------------------------------------------

typedef struct {  // one half, from its file
    uint8_t *data;  // its variables
    size_t bytes;
    void *fresh;    // and how they were at the start
    void (*main)(void);
} vb_image_t;
void vb_image_reset(const vb_image_t *i);
extern vb_image_t vb_chip, vb_pico;
void vb_chip_start(void);
void vb_chip_halt(void);
uint32_t *vb_chip_ram(uint32_t address);  // as the bus and the DMA see it
void vb_bus_signal(void);
void vb_chip_ring(void);  // the Pico wrote SDIO_MAILBOX
void vb_step(void);
uint64_t vb_now(void);      // as vb_ns(), and nothing else happens
void vb_work(uint32_t ns);  // the half was busy that long with something that is done at once here
uint32_t vb_dice(void);     // the same again with the same seed

// mac.c. at: offset in vb_registers
void vb_mac_reset(void);
void vb_mac_read(uint32_t at);  // before the chip reads it: puts the value there
void vb_mac_written(uint32_t at, uint32_t bytes);
void vb_mac_pass(void);  // time goes on, also for a chip that rests and looks at none of its registers
void vb_mac_hear(void);  // takes what came over the air

// outside.c: all that comes from outside goes through here, so that it can be recorded and given once more
void vb_outside_begin(const char *air, const char *folder, const char *record, const char *replay,
                      uint64_t *seed);  // replay also gives the seed
void vb_outside_end(void);
uint32_t vb_outside_look(uint32_t wait_us);  // in board.c: waits, and takes what has come. Returns how long it took
bool vb_air_get(air_t *m);  // the next message, if there is one
bool vb_air_put(air_t *m);  // fills in the magic number and the time. False = nobody is there
uint32_t vb_outside_us(void);           // since the last call
void vb_outside_wait(uint32_t us);      // or until something comes
void vb_serial_open(void);              // a new one, the old one vanishes
