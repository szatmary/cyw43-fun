// SPDX-License-Identifier: MIT
// The real sockets of the PC, apart from cyw_net.h, which has the same names.
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum { OS_LATER = -1, OS_REFUSED = -2, OS_BROKEN = -3 };
int os_listen(uint16_t *port);  // on 127.0.0.1. 0 = any, and gives the one it got
int os_accept(int fd);
int os_resolve(const char *host, uint32_t *ip);  // 0 or OS_BROKEN
int os_connect(uint32_t ip, uint16_t port);      // goes on alone
int os_connected(int fd);                         // 0 or one of these
int os_recv(int fd, void *data, uint32_t bytes);  // 0 = the end, or one of these
int os_send(int fd, const void *data, uint32_t bytes);
void os_end(int fd);
uint32_t os_unacked(int fd);  // bytes that the other side has not confirmed
void os_close(int fd, bool reset);
void os_wait(void);  // for a millisecond
uint32_t os_ms(void);
