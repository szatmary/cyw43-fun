// SPDX-License-Identifier: MIT
// All that comes to the board from outside: the time, messages from the air, its serial port, random numbers. With --record it is
// written to a file, and --replay takes it from there: then the same happens again, access by access, without anybody outside.
#include "board.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

enum { LONGEST_US = 50000, FULL_US = 500000 };  // a longer time between two looks: the PC did something else

static const char *folder;
static FILE *tape;
static bool replays;
static struct sockaddr_un air, own;
static int radio = -1, serial = -1, serial_end = -1;  // the last: the end of a client, so that it never closes completely
static pid_t parent;  // air.py
static uint8_t channel;
static uint8_t typed[256];  // by the client, and not read yet
static uint32_t typed_in, typed_out;

// What this call got from outside, or what it got when it was recorded
static void outside(void *data, size_t bytes) {
    if (!tape)
        return;
    if (replays && fread(data, 1, bytes, tape) != bytes) {
        fprintf(stderr, "the recording is over\n");
        exit(0);
    }
    if (!replays)
        fwrite(data, 1, bytes, tape);
}

// What goes out must be the same again, or the recording is from another program
static void same(const void *data, size_t bytes) {
    uint32_t sum = bytes;
    for (size_t i = 0; i < bytes; i++)
        sum = (sum ^ ((const uint8_t *)data)[i]) * 16777619;
    uint32_t was = sum;
    outside(&was, sizeof was);
    if (was != sum)
        vb_fail("something else happens than in the recording");
}

static uint64_t clock_us(void) {
    return clock_gettime_nsec_np(CLOCK_MONOTONIC) / 1000;
}

uint32_t vb_outside_us(void) {
    static uint64_t last;
    uint16_t d = 0;
    if (!replays) {
        if (getppid() != parent)
            vb_fail("who started it has gone");
        uint64_t now = clock_us(), passed = last ? now - last : 0;
        last = now;
        d = passed < LONGEST_US ? passed : LONGEST_US;
    }
    outside(&d, sizeof d);
    return d;
}

void vb_outside_wait(uint32_t us) {
    if (replays)
        return;
    fd_set from;
    FD_ZERO(&from);
    FD_SET(radio, &from);
    FD_SET(serial, &from);
    struct timeval t = {.tv_usec = us};
    select((radio > serial ? radio : serial) + 1, &from, NULL, NULL, &t);
}

void vb_random(void *to, size_t bytes) {
    if (!replays)
        arc4random_buf(to, bytes);
    outside(to, bytes);
}

// ---- Air -----------------------------------------------------------------------------------------

bool vb_air_get(air_t *m) {
    int16_t n = 0;
    if (!replays)
        n = recv(radio, m, sizeof *m, 0);
    outside(&n, sizeof n);
    if (n <= 0)
        return false;
    outside(m, n);
    if (n < AIR_HEAD || m->magic != AIR_MAGIC || n != AIR_HEAD + m->bytes)
        vb_fail("a message from the air with %d bytes that is not as in air.h", n);
    return true;
}

bool vb_air_put(air_t *m) {
    bool there = true;
    same(m, AIR_HEAD + m->bytes);
    m->magic = AIR_MAGIC;
    m->us = clock_us();
    channel = m->channel;
    if (!replays) {
        while (sendto(radio, m, AIR_HEAD + m->bytes, 0, (struct sockaddr *)&air, sizeof air) < 0) {
            if (errno == ENOBUFS || errno == EAGAIN) {  // the air is slow
                usleep(50);
                continue;
            }
            if (errno != ECONNREFUSED && errno != ENOENT && errno != ENOTSOCK)
                vb_fail("%s: %s", air.sun_path, strerror(errno));
            there = false;
            break;
        }
    }
    outside(&there, sizeof there);
    return there;
}

static struct sockaddr_un address(const char *path) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    if (strlen(path) >= sizeof a.sun_path)
        vb_fail("%s is longer than %zu, a path of a socket cannot be that long", path, sizeof a.sun_path - 1);
    strcpy(a.sun_path, path);
    return a;
}

// ---- Serial port ---------------------------------------------------------------------------------

void vb_serial_open(void) {
    char path[PATH_MAX], fresh[PATH_MAX];
    typed_in = typed_out = 0;
    if (replays)
        return;
    int old = serial, old_end = serial_end;
    serial = posix_openpt(O_RDWR | O_NOCTTY);
    if (serial < 0 || grantpt(serial) || unlockpt(serial))
        vb_fail("no pseudo terminal: %s", strerror(errno));
    const char *name = ptsname(serial);
    serial_end = open(name, O_RDWR | O_NOCTTY);
    struct termios t;
    tcgetattr(serial_end, &t);
    cfmakeraw(&t);
    tcsetattr(serial_end, TCSANOW, &t);
    fcntl(serial, F_SETFL, O_NONBLOCK);
    // The link has a new end at once: a client that opens it finds the old port or the new one
    snprintf(path, sizeof path, "%s/serial", folder);
    snprintf(fresh, sizeof fresh, "%s/serial.new", folder);
    unlink(fresh);
    if (symlink(name, fresh) || rename(fresh, path))
        vb_fail("%s: %s", path, strerror(errno));
    if (old < 0) {
        printf("%s\n", path);
        fflush(stdout);
    } else {  // only now, or the new one could get its name
        close(old);
        close(old_end);
    }
}

int vb_serial_get(void) {
    if (typed_out == typed_in) {
        int16_t n = 0;
        if (!replays)
            n = read(serial, typed, sizeof typed);
        outside(&n, sizeof n);
        if (n <= 0)
            return -1;
        outside(typed, n);
        typed_out = 0, typed_in = n;
    }
    return typed[typed_out++];
}

// As USB on the Pico: if nobody reads for half a second, it is lost
void vb_serial_put(const char *text, size_t bytes) {
    same(text, bytes);
    if (replays) {
        fwrite(text, 1, bytes, stdout);
        fflush(stdout);
    }
    for (uint64_t end = vb_us() + FULL_US; bytes && vb_us() < end;) {
        int16_t n = bytes;
        if (!replays)
            n = write(serial, text, bytes < 1024 ? bytes : 1024);
        outside(&n, sizeof n);
        if (n < 0) {
            vb_pico_sleep(vb_us() + 200);
            continue;
        }
        text += n;
        bytes -= n;
    }
}

// ---- Begin and end -------------------------------------------------------------------------------

void vb_outside_begin(const char *air_path, const char *to, const char *record, const char *replay, uint64_t *seed) {
    char path[PATH_MAX];
    int size = AIR_BUFFER;
    folder = to;
    replays = replay;
    if ((record || replay) && !(tape = fopen(record ? record : replay, record ? "wb" : "rb")))
        vb_fail("%s: %s", record ? record : replay, strerror(errno));
    outside(seed, sizeof *seed);
    if (replays)
        return;
    parent = getppid();
    air = address(air_path);
    snprintf(path, sizeof path, "%s/radio", folder);
    own = address(path);
    unlink(path);
    radio = socket(AF_UNIX, SOCK_DGRAM, 0);
    setsockopt(radio, SOL_SOCKET, SO_RCVBUF, &size, sizeof size);
    setsockopt(radio, SOL_SOCKET, SO_SNDBUF, &size, sizeof size);
    fcntl(radio, F_SETFL, O_NONBLOCK);
    if (bind(radio, (struct sockaddr *)&own, sizeof own))
        vb_fail("%s: %s", path, strerror(errno));
}

void vb_outside_end(void) {
    char path[PATH_MAX];
    if (tape)
        fflush(tape);
    if (radio < 0)
        return;
    // While the port still has its name. After that the board of another run may get the same one, see air.py
    snprintf(path, sizeof path, "%s/serial", folder);
    unlink(path);
    if (channel)
        sendto(radio, &(air_t){.magic = AIR_MAGIC, .kind = AIR_TUNE, .us = clock_us()}, AIR_HEAD, 0, (struct sockaddr *)&air,
               sizeof air);
    unlink(own.sun_path);
}
