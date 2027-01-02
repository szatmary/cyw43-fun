// SPDX-License-Identifier: MIT
// A board that runs on a PC: board AIR NUMBER FOLDER [--seed N] [--record FILE | --replay FILE], see docs/tests.md.
// Here is who runs when.
#include "board.h"
#include <dlfcn.h>
#include <errno.h>
#include <execinfo.h>
#include <libgen.h>
#include <limits.h>
#include <mach-o/getsect.h>
#include <mach-o/dyld.h>
#include <sanitizer/asan_interface.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

// Each half has a clock of its own, which goes on with what it does, as if it were the real one. The PC's only says how far they
// may go: AHEAD of it, so that it is asked no more often than that. If the PC cannot follow for longer than BEHIND, that time
// does not count
enum { STACKS = 3, STACK = 1 << 20, QUANTUM_BITS = 12, STEP = 20, AHEAD = 500000, BEHIND = 50000000, IDLE_US = 1000 };  // in ns
enum { CHIP, PICO };

static struct side {
    void *at;              // where it stopped: for vb_switch_stack()
    uint8_t *stack;        // two of them, the chip has a second one
    bool runs, begun;
    bool sleeps;           // until an interrupt, for the Pico also until `until`
    bool event;            // for WFE of the Pico
    bool interrupted;      // it is in an interrupt
    uint64_t until;        // ns
    uint64_t at_ns;        // its clock, since the board was started
} sides[2], *self = sides;
static int now;            // who of them has the processor: self
static void *scheduler;    // the same for schedule()
static uint64_t limit;     // until then it need not look if something else has to be done
static uint64_t outside;   // the clock of the PC
static uint64_t random_state;
static uint32_t number;
static uint8_t address[6] = {2, 'b', 'o', 'a', 'r'};

static struct {
    bool locked;
    uint64_t tick, every;
    void (*handler)(void);
    bool rang;     // the Pico, and the interrupt for it still waits: the chip has its interrupts locked, or sleeps
    uint64_t rang_at;
} chip;

static struct {
    vb_timer_t *timer;
    uint64_t watchdog;  // when it bites, 0 = off
    bool was_reset;
    void (*on_pin)(void);
    bool pin_on;
    uint64_t rang;  // when the chip last pulled it
} pico;

vb_image_t vb_chip, vb_pico;

void vb_fail(const char *format, ...) {
    va_list v;
    void *callers[40];
    va_start(v, format);
    signal(SIGTERM, SIG_IGN);  // air.py may send it now, and this has to be said to its end
    fprintf(stderr, "virtual board %u, %s, at %.6f s: ", number, now == CHIP ? "chip" : "Pico", self->at_ns / 1e9);
    vfprintf(stderr, format, v);
    fprintf(stderr, "\n");
    va_end(v);
    backtrace_symbols_fd(callers, backtrace(callers, 40), 2);
    vb_outside_end();
    _exit(3);
}

static void crash(int signal) {
    vb_fail("%s", strsignal(signal));
}

uint32_t vb_dice(void) {  // xorshift64*
    random_state ^= random_state >> 12;
    random_state ^= random_state << 25;
    random_state ^= random_state >> 27;
    return random_state * 0x2545f4914f6cdd1dull >> 32;
}

// ---- Halves --------------------------------------------------------------------------------------

// With build.py --sanitize there are guards between the variables of a half, which memcpy() would not pass
__attribute__((no_sanitize("address"))) static void copy(void *to, const void *from, size_t bytes) {
    volatile uint8_t *a = to;
    for (const uint8_t *b = from; bytes--;)
        *a++ = *b++;
}

static void load(vb_image_t *i, const char *folder, const char *name) {
    char path[PATH_MAX];
    snprintf(path, sizeof path, "%s/%s", folder, name);
    void *file = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    Dl_info info;
    if (!file || !dladdr(i->main = (void (*)(void))dlsym(file, "vb_main"), &info))
        vb_fail("%s", dlerror());
    i->data = getsegmentdata(info.dli_fbase, "__DATA", &i->bytes);
    i->fresh = malloc(i->bytes);
    copy(i->fresh, i->data, i->bytes);
}

void vb_image_reset(const vb_image_t *i) {
    copy(i->data, i->fresh, i->bytes);
}

static void enter(void) {
    (now == CHIP ? vb_chip : vb_pico).main();
    vb_fail("main() is over");
}

// Not setjmp() and longjmp(): a sanitizer looks through the whole stack at each of them
__attribute__((naked, noinline)) void vb_switch_stack(void **from, void *to, void (*begin)(void)) {
#if defined __aarch64__
    __asm volatile("sub sp, sp, #160\n stp x19, x20, [sp]\n stp x21, x22, [sp, #16]\n stp x23, x24, [sp, #32]\n"
                   "stp x25, x26, [sp, #48]\n stp x27, x28, [sp, #64]\n stp x29, x30, [sp, #80]\n stp d8, d9, [sp, #96]\n"
                   "stp d10, d11, [sp, #112]\n stp d12, d13, [sp, #128]\n stp d14, d15, [sp, #144]\n"
                   "mov x9, sp\n str x9, [x0]\n mov sp, x1\n cbz x2, 1f\n mov x29, xzr\n mov x30, xzr\n br x2\n"
                   "1: ldp x19, x20, [sp]\n ldp x21, x22, [sp, #16]\n ldp x23, x24, [sp, #32]\n ldp x25, x26, [sp, #48]\n"
                   "ldp x27, x28, [sp, #64]\n ldp x29, x30, [sp, #80]\n ldp d8, d9, [sp, #96]\n ldp d10, d11, [sp, #112]\n"
                   "ldp d12, d13, [sp, #128]\n ldp d14, d15, [sp, #144]\n add sp, sp, #160\n ret");
#elif defined __x86_64__
    __asm volatile("push %rbp\n push %rbx\n push %r12\n push %r13\n push %r14\n push %r15\n mov %rsp, (%rdi)\n mov %rsi, %rsp\n"
                   "test %rdx, %rdx\n jz 1f\n push $0\n jmp *%rdx\n"
                   "1: pop %r15\n pop %r14\n pop %r13\n pop %r12\n pop %rbx\n pop %rbp\n ret");
#else
#error "how to change the stack?"
#endif
}

static void start(int side) {
    struct side *s = &sides[side];
    if (!s->stack) {
        s->stack = mmap(NULL, STACKS * STACK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        mprotect(s->stack, getpagesize(), PROT_NONE);
        for (int k = 1; k < STACKS; k++)
            mprotect(s->stack + k * STACK, getpagesize(), PROT_NONE);
    }
    ASAN_UNPOISON_MEMORY_REGION(s->stack, STACKS * STACK);  // what it was doing there is given up
    *s = (struct side){.stack = s->stack, .runs = true, .at_ns = self->at_ns};
    vb_image_reset(side == CHIP ? &vb_chip : &vb_pico);
}

// ---- Interrupts ----------------------------------------------------------------------------------

static bool chip_due(void) {
    return chip.handler && self->at_ns >= chip.tick;
}

static bool pico_due(void) {
    return (pico.timer && self->at_ns >= pico.timer->next) || (pico.on_pin && pico.pin_on && vb_bus_pin_high());
}

static void chip_interrupt(void) {
    chip.tick += chip.every;
    if (chip.tick < self->at_ns)
        chip.tick = self->at_ns;  // only one can wait
    vb_mac_pass();
    chip.handler();
}

static void pico_interrupt(void) {
    vb_timer_t *t = pico.timer;
    sides[PICO].event = true;
    if (t && self->at_ns >= t->next) {
        t->next = self->at_ns + t->every;
        if (!t->call(t->argument))
            pico.timer = NULL;
    }
    if (pico.on_pin && pico.pin_on && vb_bus_pin_high())
        pico.on_pin();
}

// ---- Who runs ------------------------------------------------------------------------------------

static const uint64_t never = UINT64_MAX;

static uint64_t first(uint64_t a, uint64_t b) {
    return a < b ? a : b;
}

static uint64_t next_of(int side) {  // when it does something
    const struct side *s = &sides[side];
    uint64_t t = never;
    if (!s->runs)
        return never;
    if (!s->sleeps)
        return s->at_ns;
    if (side == CHIP)
        t = first(chip.handler ? chip.tick : never, chip.rang ? chip.rang_at : never);
    else {
        t = first(s->until, pico.watchdog ? pico.watchdog : never);
        t = first(t, pico.timer ? pico.timer->next : never);
        t = first(t, pico.on_pin && pico.pin_on && vb_bus_pin_high() ? pico.rang : never);
    }
    return t > s->at_ns ? t : s->at_ns;
}

static void watch_pico(void) {
    if (!pico.watchdog || sides[PICO].at_ns < pico.watchdog)
        return;
    memset(&pico, 0, sizeof pico);
    pico.was_reset = true;
    self = &sides[PICO];
    start(PICO);
    vb_serial_open();
}

uint32_t vb_outside_look(uint32_t wait_us) {
    if (wait_us)
        vb_outside_wait(wait_us);
    uint32_t us = vb_outside_us();
    outside += us * 1000ull;
    vb_mac_hear();
    return us;
}

static uint64_t next_turn(void) {  // sets `now`
    for (;;) {
        watch_pico();
        now = next_of(CHIP) < next_of(PICO) ? CHIP : PICO;
        uint64_t t = next_of(now);
        if (t <= outside + AHEAD)
            return t;
        vb_outside_look(0);
        if (t > outside + AHEAD)
            vb_outside_look(first((t - outside) / 1000, IDLE_US));
    }
}

static _Noreturn void schedule(void) {
    for (;;) {
        uint64_t t = next_turn();
        if (outside > t + BEHIND)
            outside = t + BEHIND;
        self = &sides[now];
        self->at_ns = t;
        bool begins = !self->begun;
        self->begun = true;
        vb_switch_stack(&scheduler, begins ? self->stack + STACK : self->at, begins ? enter : NULL);
    }
}

static uint64_t interrupt_at(void) {
    if (self->interrupted)
        return never;
    if (now == CHIP)
        return chip.handler && !chip.locked ? chip.tick : never;
    return pico.timer ? pico.timer->next : never;
}

// It goes on until the other half is behind by a random number of steps
static void set_limit(void) {
    uint64_t other = next_of(!now), from = other != never && other > self->at_ns ? other : self->at_ns;
    limit = first(from + (vb_dice() % (1u << vb_dice() % (QUANTUM_BITS + 1)) + 1) * STEP, interrupt_at());
    limit = first(limit, outside + AHEAD);
}

// The other half may run now. Comes back when it is our turn again
static void change(void) {
    int e = errno;  // the PC's variable is also that of the Pico
    vb_switch_stack(&self->at, scheduler, NULL);
    errno = e;
}

static void take_interrupts(void) {
    struct side *s = self;
    if (!s->interrupted && (now == CHIP ? !chip.locked && chip_due() : pico_due())) {
        int e = errno;
        s->interrupted = true;
        now == CHIP ? chip_interrupt() : pico_interrupt();
        s->interrupted = false;
        errno = e;
    }
}

static const void *written;  // a register of the MAC. It has the new value only at the next step
static uint32_t written_bytes;

void vb_step(void) {
    if (written) {
        uint32_t at = (const uint8_t *)written - vb_registers;
        written = NULL;
        vb_mac_written(at, written_bytes);
    }
    self->at_ns += STEP;
    if (self->at_ns < limit)
        return;
    change();
    take_interrupts();
    set_limit();
}

void vb_work(uint32_t ns) {
    self->at_ns += ns;
}

static bool is_register(const void *p) {
    return (uintptr_t)p - (uintptr_t)vb_registers < VB_REGISTERS;
}

static void before_load(const void *p) {
    vb_step();
    if (is_register(p))
        vb_mac_read((const uint8_t *)p - vb_registers);
}

static void before_store(const void *p, uint32_t bytes) {
    vb_step();
    if (is_register(p))
        written = p, written_bytes = bytes;
}

// What the compiler calls in the two halves: before each access, and in each block of code
#define BEFORE(bytes)                                                            \
    void __sanitizer_cov_load##bytes(void *p) { before_load(p); }                \
    void __sanitizer_cov_store##bytes(void *p) { before_store(p, bytes); }
BEFORE(1)
BEFORE(2)
BEFORE(4)
BEFORE(8)
BEFORE(16)
void __sanitizer_cov_trace_pc(void) {
    vb_step();
}

uint64_t vb_now(void) {
    return self->at_ns;
}

uint64_t vb_ns(void) {
    vb_step();
    return self->at_ns;
}

uint64_t vb_us(void) {
    return vb_ns() / 1000;
}

// ---- The chip ------------------------------------------------------------------------------------

void vb_chip_start(void) {
    memset(&chip, 0, sizeof chip);
    vb_mac_reset();
    start(CHIP);
    limit = 0;
}

uint8_t *vb_chip_side_stack(int number) {
    return sides[CHIP].stack + (2 + number) * STACK;
}

void vb_chip_signal(void) {
    vb_bus_signal();
    pico.rang = self->at_ns;
    limit = 0;
}

void vb_chip_halt(void) {
    sides[CHIP].runs = false;
    vb_mac_reset();
}

uint32_t vb_chip_lock(void) {
    bool was = chip.locked;
    chip.locked = true;
    return was;
}

void vb_chip_unlock(uint32_t was) {
    chip.locked = was;
    limit = 0;
    if (was)
        return;
    chip.rang = false;  // its interrupt runs now, and does nothing
    vb_step();          // and so does one that is due, also if the next lock follows at once
}

// As start.c has it: an interrupt that only ends cyw_sleep()
void vb_chip_ring(void) {
    if (sides[CHIP].sleeps || chip.locked)
        chip.rang = true, chip.rang_at = self->at_ns;
}

void vb_chip_timer(uint32_t every_us, void (*handler)(void)) {
    chip.every = every_us * 1000ull;
    chip.tick = self->at_ns + chip.every;
    chip.handler = every_us ? handler : NULL;
    limit = 0;
}

static void sleep_until(uint64_t until) {  // ns
    struct side *s = self;
    s->until = until;
    s->sleeps = true;
    change();
    s->sleeps = false;
    take_interrupts();
    set_limit();
}

void vb_chip_sleep(void) {  // WFI also ends if interrupts are locked
    if (!chip_due() && !chip.rang)
        sleep_until(0);
    if (!chip.locked)
        chip.rang = false;
}

void vb_chip_unused(void *memory, size_t bytes, bool unused) {
    ASAN_UNPOISON_MEMORY_REGION(memory, bytes);
    if (unused) {
        memset_pattern4(memory, (uint8_t[]){0xa8, 0x54, 0xa8, 0x54}, bytes);
        ASAN_POISON_MEMORY_REGION(memory, bytes);
    }
}

// ---- The Pico ------------------------------------------------------------------------------------

void vb_pico_timer(vb_timer_t *t) {
    if (pico.timer)
        vb_fail("only one timer");
    t->next = self->at_ns + t->every;
    pico.timer = t;
    limit = 0;
}

void vb_pico_sleep(uint64_t until_us) {
    do
        sleep_until(until_us * 1000);
    while (self->at_ns < until_us * 1000);
}

bool vb_pico_event(uint64_t until_us) {
    struct side *s = &sides[PICO];
    while (!s->event && s->at_ns < until_us * 1000)
        sleep_until(until_us * 1000);
    bool was = s->event;
    s->event = false;
    return was;
}

void vb_pico_set_event(void) {
    sides[PICO].event = true;
}

void vb_watchdog(uint32_t ms) {
    pico.watchdog = self->at_ns + ms * 1000000ull;
}

bool vb_was_reset(void) {
    return pico.was_reset;
}

void vb_bus_pin(void (*f)(void)) {
    pico.on_pin = f;
}

void vb_bus_pin_on(bool on) {
    pico.pin_on = on;
    limit = 0;
}

const uint8_t *vb_address(void) {
    return address;
}

// ---- Start ---------------------------------------------------------------------------------------

void __asan_on_error(void) {  // before its report, as in vb_fail()
    signal(SIGTERM, SIG_IGN);
}

const char *__asan_default_options(void) {  // the halves change stacks, which it cannot follow with copies of them
    return "detect_stack_use_after_return=0";
}

static void usage(void) {
    fprintf(stderr, "board AIR NUMBER FOLDER [--seed N] [--record FILE | --replay FILE]\n"
                    "AIR: path of the socket of the air, see air.h. NUMBER: 0 to 255, for the address\n"
                    "FOLDER: for its own socket, and for the link `serial` to its serial port\n");
    exit(2);
}

static void stop(int signal) {
    vb_outside_end();
    _exit(0);
}

int main(int n, char **a) {
    const char *record = NULL, *replay = NULL;
    uint64_t seed = 1;
    if (n < 4 || n % 2)
        usage();
    for (int i = 4; i < n; i += 2) {
        if (!strcmp(a[i], "--seed"))
            seed = strtoull(a[i + 1], NULL, 0);
        else if (!strcmp(a[i], "--record"))
            record = a[i + 1];
        else if (!strcmp(a[i], "--replay"))
            replay = a[i + 1];
        else
            usage();
    }
    number = address[5] = strtoul(a[2], NULL, 0);
    for (int i = 0; i < 4; i++)
        signal((int[]){SIGSEGV, SIGBUS, SIGILL, SIGTRAP}[i], crash);
    signal(SIGTERM, stop);
    signal(SIGINT, stop);
    char path[PATH_MAX], real[PATH_MAX];
    uint32_t bytes = sizeof path;
    _NSGetExecutablePath(path, &bytes);
    realpath(path, real);
    const char *folder = dirname(real);
    load(&vb_chip, folder, "chip.bundle");
    load(&vb_pico, folder, "pico.bundle");
    vb_outside_begin(a[1], a[3], record, replay, &seed);
    random_state = (seed + 1) * 0x9e3779b97f4a7c15ull;
    vb_serial_open();
    start(PICO);
    schedule();
}
