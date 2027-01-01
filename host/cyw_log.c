// SPDX-License-Identifier: MIT
// What the programs print, and where they crashed.
#include <stdio.h>
#include "pico/stdlib.h"
#include "private.h"

uint32_t cyw_log_at[2] = {CYW_LOG_ADDR, CYW_BT_LOG_ADDR};  // 0: the program has none
static uint32_t out[2];  // characters printed so far, compare cyw_log_t.in
static bool crash_told[2];
static int open_line = -1;  // the CPU whose line is not finished

void cyw_log_reset(int cpu) {
    static const cyw_log_t empty;
    if (cyw_log_at[cpu])
        cyw_write(cyw_log_at[cpu], &empty, sizeof empty);
    out[cpu] = 0;
    crash_told[cpu] = false;
}

static void end_line(void) {
    if (open_line >= 0)
        putchar('\n');
    open_line = -1;
}

static void print_text(int cpu) {
    char part[64];
    uint32_t in = cyw_r32(cyw_log_at[cpu]);
    while (out[cpu] != in) {
        uint32_t at = out[cpu] % CYW_LOG_BYTES;
        uint32_t n = MIN(MIN(sizeof part, CYW_LOG_BYTES - at), in - out[cpu]);
        cyw_read(cyw_log_at[cpu] + offsetof(cyw_log_t, text) + at, part, n);
        // The program goes on printing: is the part we have read still the old one?
        uint32_t now = cyw_r32(cyw_log_at[cpu]);
        if (now - out[cpu] > CYW_LOG_BYTES) {
            end_line();
            printf("[%s] ... some text lost, call cyw_print_log() more often\n",
                   cyw_running[cpu]->name);
            out[cpu] = now - CYW_LOG_BYTES / 2;
            in = now;
            continue;
        }
        for (uint32_t i = 0; i < n; i++) {
            char c = part[i];
            if (open_line != cpu) {
                end_line();
                printf("[%s] ", cyw_running[cpu]->name);
                open_line = cpu;
            }
            putchar(c);
            if (c == '\n')
                open_line = -1;
        }
        out[cpu] += n;
    }
}

// Where the address is in the program, as in its .json file, or 0
static uint32_t in_program(const cyw_program_t *p, uint32_t address) {
    if (p->wifi)
        address -= cyw_wifi_base;
    uint32_t begin = p->bt ? CYW_BT_RAM : p->wifi ? 0 : 0x400;
    return address >= begin && address < begin + p->len ? address : 0;
}

static const char *print_caller(const cyw_program_t *p, uint32_t address, const char *text) {
    uint32_t at = in_program(p, address);
    if (!at)
        return text;
    printf("%s0x%lx", text, (unsigned long)at);
    return ", ";
}

// Only addresses: tools/where.py finds the source lines
static void print_crash(int cpu) {
    cyw_box_t b = cyw_box(cyw_running[cpu]);
    if (b.state != CYW_FAULT)
        return;
    const cyw_program_t *p = cyw_running[cpu];
    uint32_t s = b.fault_status;
    end_line();
    uint32_t at = in_program(p, b.fault_pc);
    if (at)
        printf("[%s] crashed at 0x%lx", p->name, (unsigned long)at);
    else
        printf("[%s] crashed outside of the program at 0x%lx", p->name, (unsigned long)b.fault_pc);
    if (s & CYW_NULL)
        printf(" or just before: a null pointer, address 0 to 0x7f");
    else if (s & CYW_STACK_FULL)
        printf(" or just before: the stack is full");
    else if (s & 1u << 25)
        printf(": division by zero");
    else if (s & 1u << 24)
        printf(": address not a multiple of 4");
    else if (s & 1u << 9)
        printf(": nothing answers at address 0x%lx", (unsigned long)b.fault_addr);
    else if (s & 1u << 10)
        printf(" or just before: write to an address where nothing answers");
    else if (s & 1u << 8 || s & 7u << 16)
        printf(": not an instruction, a wrong function pointer or an overwritten stack");
    else
        printf(": status 0x%lx", (unsigned long)s);
    // The first one is lr: who called this function, or only where this function made its last call
    uint32_t lr = (b.result & ~1u) - 2;
    const char *text = print_caller(p, lr, ", called from ");
    for (int i = 0; i < 4; i++)
        if (b.arg[i] && b.arg[i] != lr)
            text = print_caller(p, b.arg[i], text);
    // A guard can report so late that the function has already returned
    if (b.seq != b.done)
        print_caller(p, b.cmd, ", in the call of ");
    putchar('\n');
    crash_told[cpu] = true;
}

void cyw_print_log(void) {
    if (cyw_chip_reset())
        return;  // the log is gone
    for (int cpu = 0; cpu < 2; cpu++) {
        if (!cyw_running[cpu])
            continue;
        if (cyw_log_at[cpu])
            print_text(cpu);
        if (!crash_told[cpu])
            print_crash(cpu);
    }
}

void cyw_check(int err) {
    while (err) {
        cyw_print_log();
        end_line();
        printf("cyw43-fun: %s\n", cyw_strerror(err));
        sleep_ms(1000);
        // Once more from the start: the terminal may have been opened just now
        for (int cpu = 0; cpu < 2; cpu++) {
            crash_told[cpu] = false;
            if (cyw_running[cpu] && cyw_log_at[cpu]) {
                uint32_t in = cyw_r32(cyw_log_at[cpu]);
                out[cpu] = in > CYW_LOG_BYTES ? in - CYW_LOG_BYTES : 0;
            }
        }
    }
}
