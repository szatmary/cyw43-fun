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
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

enum { STACK = 1 << 20, QUANTUM_BITS = 12, QUIET_TICKS = 16, IDLE_US = 1000 };
enum { CHIP, PICO };

static struct side {
    jmp_buf at;
    uint8_t *stack;        // two of them, the chip has a second one
    bool runs, begun;
    bool sleeps;           // until an interrupt, for the Pico also until `until`
    bool event;            // for WFE of the Pico
    bool interrupted;      // it is in an interrupt
    uint64_t until;
} sides[2];
static int now;            // who of them has the processor
static jmp_buf scheduler;
static int32_t budget;     // accesses until the next change
static uint64_t us, random_state;
static uint32_t number;

static struct {
    bool locked;
    uint32_t every_us, quiet;  // quiet: ticks since something has happened
    uint64_t tick;
    void (*handler)(void);
} chip;

static struct {
    vb_timer_t *timer;
    uint64_t watchdog;  // 0 = off
    bool was_reset;
    void (*on_pin)(void);
    bool pin_on;
} pico;

vb_image_t vb_chip, vb_pico;

void vb_fail(const char *format, ...) {
    va_list v;
    void *callers[40];
    va_start(v, format);
    fprintf(stderr, "virtual board %u, %s, at %.6f s: ", number, now == CHIP ? "chip" : "Pico", us / 1e6);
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

static uint32_t dice(void) {  // xorshift64*
    random_state ^= random_state >> 12;
    random_state ^= random_state << 25;
    random_state ^= random_state >> 27;
    return random_state * 0x2545f4914f6cdd1dull >> 32;
}

// ---- Halves --------------------------------------------------------------------------------------

static void load(vb_image_t *i, const char *folder, const char *name) {
    char path[PATH_MAX];
    snprintf(path, sizeof path, "%s/%s", folder, name);
    void *file = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    Dl_info info;
    if (!file || !dladdr(i->main = (void (*)(void))dlsym(file, "vb_main"), &info))
        vb_fail("%s", dlerror());
    i->data = getsegmentdata(info.dli_fbase, "__DATA", &i->bytes);
    i->fresh = malloc(i->bytes);
    memcpy(i->fresh, i->data, i->bytes);
}

void vb_image_reset(const vb_image_t *i) {
    memcpy(i->data, i->fresh, i->bytes);
}

static void enter(void) {
    (now == CHIP ? vb_chip : vb_pico).main();
    vb_fail("main() is over");
}

_Noreturn void vb_run_on(uint8_t *stack_end, void (*f)(void)) {
#if defined __aarch64__
    __asm volatile("mov sp, %0\n mov x29, xzr\n mov x30, xzr\n br %1" ::"r"(stack_end), "r"(f));
#elif defined __x86_64__
    __asm volatile("mov %0, %%rsp\n push $0\n jmp *%1" ::"r"(stack_end), "r"(f));
#else
#error "how to change the stack?"
#endif
    __builtin_unreachable();
}

static void start(int side) {
    struct side *s = &sides[side];
    if (!s->stack) {
        s->stack = mmap(NULL, 2 * STACK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        mprotect(s->stack, getpagesize(), PROT_NONE);
        mprotect(s->stack + STACK, getpagesize(), PROT_NONE);
    }
    *s = (struct side){.stack = s->stack, .runs = true};
    vb_image_reset(side == CHIP ? &vb_chip : &vb_pico);
}

// ---- Interrupts ----------------------------------------------------------------------------------

static bool chip_due(void) {
    return chip.handler && us - chip.tick >= chip.every_us;
}

static bool pico_due(void) {
    return (pico.timer && us >= pico.timer->next_us) || (pico.on_pin && pico.pin_on && vb_bus_pin_high());
}

static void chip_interrupt(void) {
    chip.tick = us;
    chip.quiet++;
    chip.handler();
}

static void pico_interrupt(void) {
    vb_timer_t *t = pico.timer;
    sides[PICO].event = true;
    if (t && us >= t->next_us) {
        t->next_us = us + t->every_us;
        if (!t->call(t->argument))
            pico.timer = NULL;
    }
    if (pico.on_pin && pico.pin_on && vb_bus_pin_high())
        pico.on_pin();
}

// ---- Who runs ------------------------------------------------------------------------------------

static bool can_run(int side) {
    const struct side *s = &sides[side];
    if (!s->runs)
        return false;
    if (!s->sleeps)
        return true;
    return side == CHIP ? chip_due() : pico_due() || us >= s->until;
}

static uint32_t until_something(void) {  // us. Nobody can run
    uint64_t next = us + IDLE_US;
    if (sides[PICO].sleeps && sides[PICO].until < next)
        next = sides[PICO].until;
    if (pico.timer && pico.timer->next_us < next)
        next = pico.timer->next_us;
    return next > us ? next - us : 0;
}

static void watch_pico(void) {
    if (!pico.watchdog || us < pico.watchdog)
        return;
    memset(&pico, 0, sizeof pico);
    pico.was_reset = true;
    start(PICO);
    vb_serial_open();
}

static _Noreturn void schedule(void) {
    _setjmp(scheduler);
    for (;;) {
        us += vb_outside_us();
        watch_pico();
        bool can[2] = {can_run(CHIP), can_run(PICO)};
        // The timer of the chip ticks each 10 us. After some ticks without anything to do it need not be that often
        if (can[CHIP] && !can[PICO] && sides[CHIP].sleeps && chip.quiet > QUIET_TICKS) {
            vb_outside_wait(until_something());
            us += vb_outside_us();
            chip.quiet = QUIET_TICKS;
            can[PICO] = can_run(PICO);
        }
        if (can[CHIP] || can[PICO]) {
            now = can[CHIP] && can[PICO] ? dice() & 1 : can[CHIP] ? CHIP : PICO;
            break;
        }
        if (!sides[CHIP].runs)
            vb_outside_wait(until_something());
    }
    if (!sides[now].begun) {  // from its beginning
        sides[now].begun = true;
        vb_run_on(sides[now].stack + STACK, enter);
    }
    _longjmp(sides[now].at, 1);
}

// The other half may run now. Comes back when it is our turn again
static void change(void) {
    int e = errno;  // the PC's variable is also that of the Pico
    struct side *s = &sides[now];
    if (!_setjmp(s->at))
        _longjmp(scheduler, 1);
    budget = dice() % (1u << dice() % (QUANTUM_BITS + 1)) + 1;
    errno = e;
}

static void take_interrupts(void) {
    struct side *s = &sides[now];
    if (!s->interrupted && (now == CHIP ? !chip.locked && chip_due() : pico_due())) {
        int e = errno;
        s->interrupted = true;
        now == CHIP ? chip_interrupt() : pico_interrupt();
        s->interrupted = false;
        errno = e;
    }
}

void vb_step(void) {
    if (--budget > 0)
        return;
    change();
    take_interrupts();
}

// What the compiler calls in the two halves: before each access, and in each block of code
#define BEFORE(bytes)                                             \
    void __sanitizer_cov_load##bytes(void *p) { vb_step(); }      \
    void __sanitizer_cov_store##bytes(void *p) { vb_step(); }
BEFORE(1)
BEFORE(2)
BEFORE(4)
BEFORE(8)
BEFORE(16)
void __sanitizer_cov_trace_pc(void) {
    vb_step();
}

uint64_t vb_us(void) {
    vb_step();
    return us;
}

void vb_active(void) {
    chip.quiet = 0;
}

// ---- The chip ------------------------------------------------------------------------------------

void vb_chip_start(void) {
    memset(&chip, 0, sizeof chip);
    start(CHIP);
}

uint8_t *vb_chip_second_stack(void) {
    return sides[CHIP].stack + 2 * STACK;
}

void vb_chip_halt(void) {
    sides[CHIP].runs = false;
}

uint32_t vb_chip_lock(void) {
    bool was = chip.locked;
    chip.locked = true;
    return was;
}

void vb_chip_unlock(uint32_t was) {
    chip.locked = was;
    if (!was && !sides[CHIP].interrupted && chip_due())
        take_interrupts();
}

void vb_chip_timer(uint32_t every_us, void (*handler)(void)) {
    chip.every_us = every_us;
    chip.tick = us;
    chip.handler = every_us ? handler : NULL;
}

static void sleep_until(uint64_t until) {
    struct side *s = &sides[now];
    s->until = until;
    s->sleeps = true;
    change();
    s->sleeps = false;
    take_interrupts();
}

void vb_chip_sleep(void) {  // WFI also ends if interrupts are locked
    if (!chip_due())
        sleep_until(0);
}

// ---- The Pico ------------------------------------------------------------------------------------

void vb_pico_timer(vb_timer_t *t) {
    if (pico.timer)
        vb_fail("only one timer");
    t->next_us = us + t->every_us;
    pico.timer = t;
}

void vb_pico_sleep(uint64_t until_us) {
    do
        sleep_until(until_us);
    while (us < until_us);
}

bool vb_pico_event(uint64_t until_us) {
    struct side *s = &sides[PICO];
    while (!s->event && us < until_us)
        sleep_until(until_us);
    bool was = s->event;
    s->event = false;
    return was;
}

void vb_pico_set_event(void) {
    sides[PICO].event = true;
}

void vb_watchdog(uint32_t ms) {
    pico.watchdog = us + ms * 1000ull;
}

bool vb_was_reset(void) {
    return pico.was_reset;
}

void vb_bus_pin(void (*f)(void)) {
    pico.on_pin = f;
}

void vb_bus_pin_on(bool on) {
    pico.pin_on = on;
}

uint32_t vb_number(void) {
    return number;
}

// ---- Start ---------------------------------------------------------------------------------------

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
    number = strtoul(a[2], NULL, 0) & 255;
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
