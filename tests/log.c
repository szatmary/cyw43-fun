// The crash report of pico/bus/cyw_log.c without a board. See offline.py.
#include <assert.h>
#include <stdio.h>
#include "private.h"

const cyw_program_t *cyw_running[2];
uint32_t cyw_wifi_base = 0x30000;
static cyw_box_t box;

bool cyw_chip_reset(void) { return false; }
uint32_t cyw_r32(uint32_t a) { return 0; }
void cyw_read(uint32_t a, void *p, size_t n) { assert(false); }
void cyw_write(uint32_t a, const void *p, size_t n) {}
cyw_box_t cyw_box(const cyw_program_t *p) { return box; }
const char *cyw_strerror(int e) { return ""; }

int main(void) {
    static const cyw_program_t app = {.wifi = true, .len = 0x800, .log = 0, .name = "app"};
    cyw_running[CYW_WIFI_CPU] = &app;
    box = (cyw_box_t){.state = CYW_FAULT, .fault_pc = 0x30102, .fault_status = 1u << 25, .result = 0x30203};
    box.arg[0] = 0x30200;  // lr once more
    box.arg[1] = 0x30300;
    box.arg[2] = 0x30900;  // not in the program
    cyw_print_log();
    cyw_print_log();  // only once
    cyw_log_reset(CYW_WIFI_CPU);
    box = (cyw_box_t){.state = CYW_FAULT, .fault_pc = 0x1000, .fault_status = 0x10, .seq = 2, .done = 1, .cmd = 0x30040};
    cyw_print_log();
}
