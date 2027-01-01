// SPDX-License-Identifier: MIT
// Checks what the application gives to http_open() and http_reply(), before it goes to the chip.
#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    bool tls;            // https
    const char *host;    // in the URL, with the port: the value of the header Host
    uint16_t host_bytes, name_bytes;  // the name is the host without the port
    uint16_t port;
    const char *path;    // with the query. Without a '/' at its start one is missing
    uint16_t path_bytes;
} http_url_t;
int http_url_parse(const char *url, http_url_t *u);  // 0 or EINVAL

// True if every line is "Name: value\r\n" and none is one that the chip makes itself. NULL is right too
bool http_lines_valid(const char *lines);
bool http_lines_have(const char *lines, const char *name);  // name with the ':'. For valid lines
bool http_value_valid(const char *value);  // has no end of line or other control characters
