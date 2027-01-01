// SPDX-License-Identifier: MIT
// Flash of 32 KB, see tests/homekit/flash.c.
#pragma once
#include <stddef.h>
#include <stdint.h>

#define FLASH_SECTOR_SIZE     4096u
#define FLASH_PAGE_SIZE       256u
#define PICO_FLASH_SIZE_BYTES (8 * 4096u)
#define XIP_BASE              ((uintptr_t)mock_flash)
extern uint8_t *mock_flash;
void flash_range_erase(uint32_t offset, size_t bytes);
void flash_range_program(uint32_t offset, const uint8_t *data, size_t bytes);
