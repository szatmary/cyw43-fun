# The cryptography of HomeKit in the chip: is it right, and how long does it take?
include(${CYW_ROOT}/modules/net/crypto/crypto.cmake)
set(hk ${CYW_ROOT}/modules/net/homekit)
cyw_add_program(homekit_speed SOURCES speed.c vectors.c ${hk}/hk_srp.c INCLUDES ${hk} HEADERS speed.h
  LIBRARIES cyw_crypto WIFI STACK 8192 OPTIONS -Os)
add_executable(homekit_speed_test speed_main.c)
target_link_libraries(homekit_speed_test cyw_wifi homekit_speed pico_cyw43_arch_none)
pico_enable_stdio_usb(homekit_speed_test 1)
pico_enable_stdio_uart(homekit_speed_test 0)
pico_add_extra_outputs(homekit_speed_test)
