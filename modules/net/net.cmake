# TCP/IP in the Wi-Fi chip with a POSIX-like API on the Pico, see cyw_net.h. After cyw43_fun.cmake:
#   include(/path/to/cyw43-fun/modules/net/net.cmake)
#   target_link_libraries(my_project cyw_net)
# CYW_NET_SOCKETS, CYW_NET_RX_BYTES and CYW_NET_TX_BYTES change the size of it, see cyw_net_types.h.
include_guard(GLOBAL)
option(CYW_NET_BLUETOOTH "Use the Wi-Fi firmware that can run together with Bluetooth; leaves 20 KB less in the chip" OFF)
set(dir ${CMAKE_CURRENT_LIST_DIR})
foreach(v CYW_NET_SOCKETS CYW_NET_RX_BYTES CYW_NET_TX_BYTES)
  if(${v})
    list(APPEND sizes -D${v}=${${v}})
  endif()
endforeach()
foreach(f core/init core/def core/dns core/inet_chksum core/ip core/mem core/memp core/netif core/pbuf core/tcp
    core/tcp_in core/tcp_out core/timeouts core/udp core/ipv4/dhcp core/ipv4/etharp core/ipv4/icmp core/ipv4/ip4
    core/ipv4/ip4_addr netif/ethernet)
  list(APPEND lwip ${PICO_LWIP_PATH}/src/${f}.c)
endforeach()
cyw_add_library(cyw_net_lwip SOURCES ${lwip} INCLUDES ${dir}/chip ${dir} ${PICO_LWIP_PATH}/src/include OPTIONS -Os ${sizes})
cyw_add_program(cyw_net_chip SOURCES ${dir}/chip/net.c HEADERS ${dir}/cyw_net_types.h WIFI STACK 4096
  LIBRARIES cyw_net_lwip INCLUDES ${CYW_ROOT}/chip OPTIONS -Os)
string(REPLACE "-D" "" definitions "${sizes}")
target_compile_definitions(cyw_net_chip PUBLIC ${definitions})
add_library(cyw_net INTERFACE)
target_sources(cyw_net INTERFACE ${dir}/socket.c)
target_include_directories(cyw_net INTERFACE ${dir})
target_link_libraries(cyw_net INTERFACE $<IF:$<BOOL:${CYW_NET_BLUETOOTH}>,cyw_wifi_bt,cyw_wifi> cyw_net_chip pico_cyw43_arch_none pico_rand)
target_link_options(cyw_net INTERFACE -Wl,--wrap=cyw43_cb_process_async_event)  # see socket.c
unset(dir)
unset(sizes)
unset(lwip)
unset(definitions)
