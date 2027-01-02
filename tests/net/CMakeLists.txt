include(${CYW_ROOT}/cmake/net.cmake)
add_executable(net_test main.c ops.c ../limit.c)
target_link_options(net_test PRIVATE -Wl,--wrap=net_others,--wrap=net_look_at)
target_link_libraries(net_test cyw_net)
pico_enable_stdio_usb(net_test 1)
pico_add_extra_outputs(net_test)
if(CYW_NET_HTTP)
  target_compile_definitions(net_test PRIVATE CYW_NET_HTTP=1)  # commands for tests/ap.py
endif()
if(CYW_NET_MQTT)
  target_sources(net_test PRIVATE mqtt_ops.c)  # commands for tests/mqtt.py
  target_compile_definitions(net_test PRIVATE CYW_NET_MQTT=1)
  if(CYW_NET_TLS)
    target_compile_definitions(net_test PRIVATE CYW_NET_TLS=1)
  endif()
endif()
if(CYW_NET_MDNS)
  target_sources(net_test PRIVATE mdns_ops.c)  # commands for tests/mdns.py
endif()
if(CYW_NET_ESPNOW)
  target_sources(net_test PRIVATE espnow_ops.c)  # commands for tests/espnow.py
endif()
if(CYW_NET_BLUETOOTH)
  target_sources(net_test PRIVATE bt_ops.c)  # commands for tests/bt_own.py
  include(${CYW_ROOT}/pico/store/store.cmake)
  target_link_libraries(net_test cyw_store)  # where this program keeps the keys of bonded devices
endif()
if(CYW_NET_REKEY)
  target_sources(net_test PRIVATE rekey.c)  # commands for tests/rekey.py
endif()
