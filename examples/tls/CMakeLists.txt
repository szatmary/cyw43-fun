# Only built with -DBEARSSL_PATH=/path/to/BearSSL -DMICRO_ECC_PATH=/path/to/micro-ecc
include(${CYW_ROOT}/modules/net/tls/tls.cmake)

set(lwip ${PICO_LWIP_PATH}/src)
foreach(f core/init core/def core/dns core/inet_chksum core/ip core/mem core/memp core/netif core/pbuf core/stats core/tcp
    core/tcp_in core/tcp_out core/timeouts core/udp core/ipv4/etharp core/ipv4/ip4 core/ipv4/ip4_addr netif/ethernet)
  list(APPEND lwip_sources ${lwip}/${f}.c)
endforeach()
cyw_add_library(chip_lwip SOURCES ${lwip_sources} INCLUDES chip ${lwip}/include OPTIONS -Os)

cyw_add_program(tls_chip SOURCES chip/tunnel.c ${CYW_TLS_SOURCES} HEADERS protocol.h WIFI STACK 6800
  LIBRARIES chip_bearssl chip_ecc chip_lwip INCLUDES ${CYW_TLS_DIR} OPTIONS -Os)

add_executable(tls main.c tunnel.c)
target_include_directories(tls PRIVATE ${CMAKE_CURRENT_LIST_DIR} ${CYW_TLS_DIR})
target_link_libraries(tls tls_chip cyw_wifi pico_cyw43_arch_lwip_threadsafe_background pico_lwip_sntp)
pico_enable_stdio_usb(tls 1)
# Nothing is connected to its input, and that puts a wrong character before the first command
pico_enable_stdio_uart(tls 0)
pico_add_extra_outputs(tls)
