// SPDX-License-Identifier: MIT
// What the code for the Pico uses of the pico-sdk, for a virtual board. build.py makes all the headers of the SDK include this one.
#pragma once
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#define wait wait_for_process  // cyw_program.c has a wait() of its own
#include <stdlib.h>
#undef wait
#include <string.h>
#include "../board.h"
// The standard headers of macOS define names of cyw_net.h as macros
#undef htons
#undef ntohs
#undef htonl
#undef ntohl
#undef MIN
#undef MAX
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define count_of(a) (sizeof(a) / sizeof(a)[0])
#define __noinline __attribute__((noinline))
#define hard_assert(x) ((x) ? (void)0 : vb_fail("%s", #x))
#define PICO_BOARD "virtual"
typedef unsigned uint;

// ---- pico/stdlib.h, pico/time.h ------------------------------------------------------------------

typedef uint64_t absolute_time_t;
typedef struct repeating_timer {
    vb_timer_t timer;
    void *user_data;
    bool (*callback)(struct repeating_timer *t);
} repeating_timer_t;
enum { PICO_ERROR_TIMEOUT = -1 };

static inline uint64_t time_us_64(void) { return vb_us(); }
static inline uint32_t time_us_32(void) { return vb_us(); }
static inline absolute_time_t get_absolute_time(void) { return vb_us(); }
static inline absolute_time_t from_us_since_boot(uint64_t us) { return us; }
static inline uint64_t to_us_since_boot(absolute_time_t t) { return t; }
static inline uint32_t to_ms_since_boot(absolute_time_t t) { return t / 1000; }
static inline absolute_time_t make_timeout_time_ms(uint32_t ms) { return vb_us() + ms * 1000ull; }
static inline bool time_reached(absolute_time_t t) { return vb_us() >= t; }
static inline void sleep_us(uint64_t us) { vb_pico_sleep(vb_us() + us); }
static inline void sleep_ms(uint32_t ms) { vb_pico_sleep(vb_us() + ms * 1000ull); }
static inline void busy_wait_us(uint32_t us) { sleep_us(us); }
static inline void tight_loop_contents(void) { vb_step(); }
bool add_repeating_timer_ms(int32_t ms, bool (*call)(repeating_timer_t *), void *user_data, repeating_timer_t *t);

bool stdio_init_all(void);
void stdio_flush(void);
int getchar_timeout_us(uint32_t us);
void stdio_set_chars_available_callback(void (*f)(void *), void *argument);

// ---- pico/rand.h, pico/unique_id.h, pico/bootrom.h, hardware/watchdog.h, hardware/sync.h, malloc.h -----

typedef struct { uint8_t id[8]; } pico_unique_board_id_t;
void pico_get_unique_board_id(pico_unique_board_id_t *to);
uint64_t get_rand_64(void);
_Noreturn void reset_usb_boot(uint32_t pins, uint32_t off);
void watchdog_enable(uint32_t ms, bool pause);
void watchdog_update(void);
static inline bool watchdog_enable_caused_reboot(void) { return vb_was_reset(); }
static inline void __sev(void) { vb_pico_set_event(); }
bool best_effort_wfe_or_timeout(absolute_time_t t);
struct mallinfo { int uordblks; };
static inline struct mallinfo mallinfo(void) { return (struct mallinfo){0}; }  // not known here

typedef struct { uint32_t randombit; } rosc_t;
rosc_t *sdk_rosc(void);  // another bit each time
#define rosc_hw sdk_rosc()

// ---- For cyw_host.c: pins, PIO and DMA. Only the transfers do something ---------------------------

typedef struct { const uint16_t *instructions; } pio_program_t;
typedef struct { uint32_t fdebug, txf[4], rxf[4]; } *PIO;
typedef struct { int unused; } pio_sm_config, dma_channel_config;
enum { PIO_FDEBUG_TXSTALL_LSB = 24, clk_sys = 0, GPIO_IRQ_LEVEL_HIGH = 8, GPIO_DRIVE_STRENGTH_12MA = 0, GPIO_SLEW_RATE_FAST = 0,
       IO_IRQ_BANK0 = 0, IO_BANK0_GPIO0_CTRL_FUNCSEL_LSB = 0, PADS_BANK0_GPIO0_IE_BITS = 0, PADS_BANK0_GPIO0_PDE_BITS = 0,
       PADS_BANK0_GPIO0_OD_BITS = 0, PADS_BANK0_GPIO0_PUE_BITS = 0 };
struct sdk_pins { struct { uint32_t ctrl; } io[30]; };
struct sdk_pads { uint32_t io[30]; };
extern struct sdk_pins *const io_bank0_hw;
extern struct sdk_pads *const pads_bank0_hw;

bool pio_claim_free_sm_and_add_program_for_gpio_range(const pio_program_t *p, PIO *pio, uint *sm, uint *offset, uint pin,
                                                      uint count, bool set_base);
int dma_claim_unused_channel(bool required);
void dma_channel_transfer_to_buffer_now(uint channel, uint32_t *to, uint32_t words);
void dma_channel_transfer_from_buffer_now(uint channel, const uint32_t *from, uint32_t words);
static inline bool dma_channel_is_busy(uint channel) { return false; }
static inline uint32_t clock_get_hz(uint clock) { return 125000000; }
static inline uint pio_get_funcsel(PIO pio) { return 0; }
static inline uint pio_get_dreq(PIO pio, uint sm, bool tx) { return 0; }

void gpio_init(uint pin);
void gpio_put(uint pin, bool high);
void gpio_add_raw_irq_handler(uint pin, void (*f)(void));
void gpio_set_irq_enabled(uint pin, uint32_t events, bool on);
uint32_t gpio_get_irq_event_mask(uint pin);

#define pio_remove_program_and_unclaim_sm(...)     ((void)0)
#define pio_set_input_sync_bypass_with_mask64(...) ((void)0)
#define pio_sm_init(...)                           ((void)0)
#define pio_sm_set_pins_with_mask64(...)           ((void)0)
#define pio_sm_set_pindirs_with_mask64(...)        ((void)0)
#define pio_sm_set_enabled(...)                    ((void)0)
#define sm_config_set_out_pins(...)                ((void)0)
#define sm_config_set_in_pins(...)                 ((void)0)
#define sm_config_set_set_pins(...)                ((void)0)
#define sm_config_set_sideset_pins(...)            ((void)0)
#define sm_config_set_in_shift(...)                ((void)0)
#define sm_config_set_out_shift(...)               ((void)0)
#define gpio_set_drive_strength(...)               ((void)0)
#define gpio_set_slew_rate(...)                    ((void)0)
#define gpio_set_pulls(...)                        ((void)0)
#define gpio_set_input_hysteresis_enabled(...)     ((void)0)
#define gpio_set_function(...)                     ((void)0)
#define gpio_set_dir(...)                          ((void)0)
#define irq_set_enabled(...)                       ((void)0)
#define hw_write_masked(...)                       ((void)0)
#define dma_channel_cleanup(...)                   ((void)0)
#define dma_channel_unclaim(...)                   ((void)0)
#define dma_channel_configure(...)                 ((void)0)
#define dma_channel_get_default_config(...)        ((dma_channel_config){0})
#define channel_config_set_bswap(...)              ((void)0)
#define channel_config_set_dreq(...)               ((void)0)
#define channel_config_set_write_increment(...)    ((void)0)
#define channel_config_set_read_increment(...)     ((void)0)

// cyw_gspi.pio.h: cyw_host.c only adds its delays to these
enum { cyw_gspi_offset_pad, cyw_gspi_offset_get, cyw_gspi_offset_idle = 3, cyw_gspi_offset_put, cyw_gspi_offset_pad_low = 6 };
static const uint16_t cyw_gspi_program_instructions[7];
static const pio_program_t cyw_gspi_program = {cyw_gspi_program_instructions};
static inline pio_sm_config cyw_gspi_program_get_default_config(uint offset) { return (pio_sm_config){0}; }
