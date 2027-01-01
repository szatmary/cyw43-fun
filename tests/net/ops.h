// Text commands that work with sockets, for tests/net.py. ops.c is the same on the board and on a PC; the platform is
// main.c on the board and native/main.c on a PC.
//
// A line is "[seconds] command arguments". The answer is one line, "OK us values" or "FAIL us reason details": us is the
// time the command took and reason an errno name, or EOF, DATA, STALL, USAGE. A command that takes longer than the given
// seconds (default 30) ends the program: the board restarts, the PC program is killed.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *name;
    int arguments;  // at least
    void (*run)(char **argument, int count);
} command_t;

// ---- Platform -----------------------------------------------------------------------------------

extern const command_t platform_commands[];       // ends with a name of NULL
uint64_t platform_us(void);
void platform_wait_ms(uint32_t ms);
void platform_limit(uint32_t seconds);            // from now on, until the next call
bool platform_read_line(char *line, size_t size);  // without the end of line. false = it was too long

// ---- For the commands ---------------------------------------------------------------------------

void ops_run(void);  // never returns
void ops_ok(const char *format, ...) __attribute__((format(printf, 1, 2)));
void ops_fail(const char *reason, const char *format, ...) __attribute__((format(printf, 2, 3)));
void ops_errno(const char *format, ...) __attribute__((format(printf, 1, 2)));  // ops_fail() with the name of errno
void ops_result(int r);  // of a call that gives -1 and errno on failure
void ops_choose(const command_t *list, char **word, int count);  // runs word[0] of the list with the words after it
uint32_t ops_number(const char *text);
// Byte number `at` of an endless stream, a different one for each seed. net.py has the same function
void ops_pattern(uint8_t *to, size_t bytes, uint32_t seed, uint32_t at);
uint32_t ops_crc32(const uint8_t *data, size_t bytes);  // as zlib.crc32() in Python
