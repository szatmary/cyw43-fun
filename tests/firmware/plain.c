// The firmware as tools/wifi_firmware.py makes it without packing
#include <stdint.h>
#define CYW43_RESOURCE_ATTRIBUTE
#define cyw_unpacker plain_unpacker
#define fw_data      plain_data
#include "plain.h"

const uint32_t plain_bytes = CYW43_WIFI_FW_LEN;
