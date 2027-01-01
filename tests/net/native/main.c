// The commands of ops.c on a PC, to check net.py and ops.c without a board. Commands come from stdin. net.py builds it
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>
#include "../ops.h"

enum { SOCKETS = 16 };  // so many at once, as if the chip had no more

static int open_files(void) {
    int n = 0;
    for (int fd = 0; fd < getdtablesize(); fd++)
        n += fcntl(fd, F_GETFD) >= 0;
    return n;
}

static void do_hello(char **a, int n) {
    ops_ok("board=native reset=power started=1");
}

static void do_memory(char **a, int n) {
    ops_ok("files=%d", open_files());
}

// Takes name and password as the board does, but there is no network to join
static void do_join(char **a, int n) {
    char name[34], password[65];
    bool whole = platform_read_line(name, sizeof name);
    whole &= platform_read_line(password, sizeof password);
    if (whole && *name && *password)
        ops_ok("");
    else
        ops_fail("USAGE", " name and password");
}

const command_t platform_commands[] = {
    {"hello", 0, do_hello},
    {"memory", 0, do_memory},
    {"join", 0, do_join},
    {NULL, 0, NULL},
};

uint64_t platform_us(void) {
    return clock_gettime_nsec_np(CLOCK_MONOTONIC) / 1000;
}

void platform_wait_ms(uint32_t ms) {
    usleep(ms * 1000);
}

void platform_limit(uint32_t seconds) {
    alarm(seconds);
}

bool platform_read_line(char *line, size_t size) {
    alarm(0);
    size_t n = 0;
    bool whole = true;
    for (int c; (c = getchar()) != '\n';) {
        if (c == EOF)
            exit(0);
        if (n < size - 1)
            line[n++] = c;
        else
            whole = false;
    }
    line[n] = 0;
    return whole;
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);  // as on the board: only EPIPE
    struct rlimit most = {.rlim_cur = open_files() + SOCKETS, .rlim_max = open_files() + SOCKETS};
    if (setrlimit(RLIMIT_NOFILE, &most)) {
        perror("setrlimit");
        return 1;
    }
    ops_run();
}
