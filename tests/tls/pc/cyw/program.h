// What pico/sockets/places.c needs of the library, for tests/tls_words.c
#pragma once
#include <stddef.h>
#include <stdint.h>
extern uint32_t cyw_net_chip_places;
void cyw_read(uint32_t address, void *to, size_t bytes);
void cyw_write(uint32_t address, const void *from, size_t bytes);
