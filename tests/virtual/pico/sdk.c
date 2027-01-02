// SPDX-License-Identifier: MIT
// The pico-sdk of a virtual board, and its printf().
#include <stdarg.h>
#include "sdk.h"

enum { POWER_PIN = 23, LINE = 1024 };

int pico_main(void);

void vb_main(void) {
    pico_main();
}

// ---- Output --------------------------------------------------------------------------------------
// A long has 32 bits on the Pico and 64 here, and the values are made for the Pico: %lu is %u

static int format_as_on_pico(char *to, size_t size, const char *format, va_list v) {
    char same[512], *p = same;
    bool inside = false;
    if (strlen(format) >= sizeof same)
        vb_fail("a format of %zu characters", strlen(format));
    for (const char *f = format; *f; f++) {
        if (*f == '%')
            inside = !inside;
        else if (inside && *f == 'l' && f[1] == 'l')
            *p++ = *f++;
        else if (inside && *f == 'l')
            continue;
        else if (inside && !strchr("0123456789+-# .*hzjt", *f))
            inside = false;
        *p++ = *f;
    }
    *p = 0;
    return (vsnprintf)(to, size, same, v);
}

static char line[LINE];
static size_t used;

void stdio_flush(void) {
    vb_serial_put(line, used);
    used = 0;
}

int putchar(int c) {
    line[used++] = c;
    if (c == '\n' || used == sizeof line)
        stdio_flush();
    return c;
}

int vprintf(const char *format, va_list v) {
    static char text[40000];
    int n = format_as_on_pico(text, sizeof text, format, v);
    for (int i = 0; i < n && i < (int)sizeof text - 1; i++)
        putchar(text[i]);
    return n;
}

int printf(const char *format, ...) {
    va_list v;
    va_start(v, format);
    int n = vprintf(format, v);
    va_end(v);
    return n;
}

int snprintf(char *to, size_t size, const char *format, ...) {
    va_list v;
    va_start(v, format);
    int n = format_as_on_pico(to, size, format, v);
    va_end(v);
    return n;
}

// ---- Input ---------------------------------------------------------------------------------------
// As the USB of pico-sdk: it looks for input in an interrupt of its own each ms, and tells the program

enum { LOOK_US = 1000 };
static int typed = -1;  // read from the port and not yet by the program
static void (*on_typed)(void *);
static void *on_typed_argument;

static bool is_typed(void) {
    if (typed < 0)
        typed = vb_serial_get();
    return typed >= 0;
}

int getchar_timeout_us(uint32_t us) {
    uint64_t end = vb_us() + us;
    if (used)
        stdio_flush();
    while (!is_typed() && vb_us() < end)
        vb_pico_sleep(MIN(vb_us() + 200, end));
    int c = typed < 0 ? PICO_ERROR_TIMEOUT : typed;
    typed = -1;
    return c;
}

void stdio_set_chars_available_callback(void (*f)(void *), void *argument) {
    on_typed = f;
    on_typed_argument = argument;
}

bool best_effort_wfe_or_timeout(absolute_time_t t) {
    while (vb_us() < t) {
        if (on_typed && is_typed())
            on_typed(on_typed_argument);
        if (vb_pico_event(MIN(t, vb_us() + LOOK_US)))
            break;
    }
    return vb_us() >= t;
}

bool stdio_init_all(void) {
    return true;
}

// ---- Time, watchdog and the rest -----------------------------------------------------------------

static bool call_timer(void *t) {
    repeating_timer_t *r = t;
    return r->callback(r);
}

bool add_repeating_timer_ms(int32_t ms, bool (*call)(repeating_timer_t *), void *user_data, repeating_timer_t *t) {
    *t = (repeating_timer_t){{.every = abs(ms) * 1000000ull, .call = call_timer, .argument = t}, user_data, call};
    vb_pico_timer(&t->timer);
    return true;
}

static uint32_t watchdog_ms;

void watchdog_enable(uint32_t ms, bool pause) {
    watchdog_ms = ms;
    vb_watchdog(ms);
}

void watchdog_update(void) {
    vb_watchdog(watchdog_ms);
}

uint64_t get_rand_64(void) {
    uint64_t v;
    vb_random(&v, sizeof v);
    return v;
}

rosc_t *sdk_rosc(void) {
    static uint64_t bits;
    static uint32_t left;
    static rosc_t now;
    if (!left--)
        bits = get_rand_64(), left = 63;
    now.randombit = bits >> left & 1;
    return &now;
}

void pico_get_unique_board_id(pico_unique_board_id_t *to) {
    *to = (pico_unique_board_id_t){0};
    memcpy(to->id + 2, vb_address(), 6);
}

void reset_usb_boot(uint32_t pins, uint32_t off) {
    exit(0);
}

// ---- Pins, PIO and DMA ---------------------------------------------------------------------------

static struct sdk_pins pins;
static struct sdk_pads pads;
struct sdk_pins *const io_bank0_hw = &pins;
struct sdk_pads *const pads_bank0_hw = &pads;
static uint32_t *reads_to;

bool pio_claim_free_sm_and_add_program_for_gpio_range(const pio_program_t *p, PIO *to, uint *sm, uint *offset, uint pin,
                                                      uint count, bool set_base) {
    static __typeof__(*(PIO)0) pio;
    *to = &pio;
    *sm = *offset = 0;
    return true;
}

int dma_claim_unused_channel(bool required) {
    static int next;
    return next++;
}

void dma_channel_transfer_to_buffer_now(uint channel, uint32_t *to, uint32_t words) {
    reads_to = to;
}

// Everything is over when it returns. On the Pico the program goes on meanwhile
void dma_channel_transfer_from_buffer_now(uint channel, const uint32_t *from, uint32_t words) {
    vb_bus(from, words, reads_to);
}

void gpio_init(uint pin) {
    gpio_put(pin, false);
}

void gpio_put(uint pin, bool high) {
    if (pin == POWER_PIN)
        vb_bus_power(high);
}

void gpio_add_raw_irq_handler(uint pin, void (*f)(void)) {
    vb_bus_pin(f);
}

void gpio_set_irq_enabled(uint pin, uint32_t events, bool on) {
    vb_bus_pin_on(on);
}

uint32_t gpio_get_irq_event_mask(uint pin) {
    return vb_bus_pin_high() ? GPIO_IRQ_LEVEL_HIGH : 0;
}
