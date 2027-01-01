// examples/wifi_bare/join.c calls the chip with the names of the example; here the program is another one
#pragma once
#include "cyw_net_chip.h"
#define wmac_start      cyw_net_chip_radio_start
#define wmac_tune       cyw_net_chip_radio_tune
#define wmac_slot       cyw_net_chip_radio_slot
#define wmac_join       cyw_net_chip_radio_join
#define wmac_send       cyw_net_chip_radio_send
#define wmac_pop_frames cyw_net_chip_pop_to_pico
