# The radio of the controller in tests/homekit_ble_board.py: BTstack on the Pico with the unchanged firmware
cmake_minimum_required(VERSION 3.20)
include($ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake)
project(homekit_radio C CXX ASM)
pico_sdk_init()
add_executable(homekit_radio main.c)
target_include_directories(homekit_radio PRIVATE ${CMAKE_CURRENT_LIST_DIR}/../../wifi_bt/peer)  # btstack_config.h
target_link_libraries(homekit_radio pico_stdlib pico_btstack_ble pico_btstack_cyw43 pico_cyw43_arch_none hardware_watchdog)
pico_enable_stdio_usb(homekit_radio 1)
pico_enable_stdio_uart(homekit_radio 0)
pico_add_extra_outputs(homekit_radio)
