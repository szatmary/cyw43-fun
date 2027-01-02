# Bluetooth in the Wi-Fi chip, at the same time as TCP/IP or alone; commands over USB, see main.c.
#   cmake -B build -S tests/wifi_bt -DPICO_BOARD=pico_w [-DCYW_BT_CLASSIC=ON] [-DALONE=ON]
cmake_minimum_required(VERSION 3.20)
include($ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake)
project(wifi_bt C CXX ASM)
pico_sdk_init()
include(${CMAKE_CURRENT_LIST_DIR}/../../cyw43_fun.cmake)
option(ALONE "Without Wi-Fi and TCP/IP" OFF)
if(ALONE)
  include(${CYW_ROOT}/addons/bluetooth/bluetooth.cmake)
  set(library cyw_bt)
  cyw_add_program(bt_gatt_test SOURCES gatt_chip.c
    ${CYW_ROOT}/addons/bluetooth/chip/alone.c ${CYW_BT_SOURCES} LIBRARIES cyw_bt_stack
    HEADERS ${CYW_ROOT}/addons/bluetooth/cyw_bt_types.h
    OPTIONS -Os ${CYW_BT_OPTIONS} -DCYW_BT_CHIP_CHARACTERISTICS=3)
else()
  set(CYW_NET_BLUETOOTH ON)
  if(NOT CYW_NET_SOCKETS)
    set(CYW_NET_SOCKETS 4)
    set(CYW_NET_RX_BYTES 4096)
    set(CYW_NET_TX_BYTES 4096)
  endif()
  include(${CYW_ROOT}/cmake/net.cmake)
  set(library cyw_net)
endif()
include(${CYW_ROOT}/pico/store/store.cmake)  # where this program keeps the keys of bonded devices
add_executable(wifi_bt main.c)
target_link_libraries(wifi_bt ${library} cyw_store hardware_flash hardware_watchdog)
pico_enable_stdio_usb(wifi_bt 1)
pico_enable_stdio_uart(wifi_bt 0)
pico_add_extra_outputs(wifi_bt)
