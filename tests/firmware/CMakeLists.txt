# Starts of the Wi-Fi firmware, packed or not (CYW_FIRMWARE_COMPRESSED). plain.h: the firmware as it has to be in the chip
cyw_add_program(firmware_echo SOURCES ../beside/echo.c WIFI)
foreach(wifi cyw_wifi cyw_wifi_bt)
  string(REPLACE cyw_wifi firmware name ${wifi})
  set(from w43439A0_7_95_49_00_combined.h)
  if(wifi STREQUAL cyw_wifi_bt)
    set(from wb43439A0_7_95_49_00_combined.h)
  endif()
  set(plain ${CMAKE_CURRENT_BINARY_DIR}/${name}_plain)
  add_custom_command(OUTPUT ${plain}/plain.h
    COMMAND ${Python3_EXECUTABLE} ${CYW_ROOT}/tools/wifi_firmware.py ${PICO_CYW43_DRIVER_PATH}/firmware/${from}
      ${plain}/plain.h --gcc ${CYW_GCC}
    DEPENDS ${CYW_ROOT}/tools/wifi_firmware.py ${CYW_ROOT}/tools/pack.py VERBATIM)
  add_executable(${name} main.c plain.c ${plain}/plain.h)
  target_include_directories(${name} PRIVATE ${plain} ${CYW_ROOT}/host)
  target_link_libraries(${name} ${wifi} pico_cyw43_arch_none hardware_watchdog firmware_echo)
  if(CYW_FIRMWARE_COMPRESSED)
    target_link_options(${name} PRIVATE -Wl,--wrap=cyw43_write_bytes -Wl,--wrap=cyw43_read_reg_u8)
  endif()
  pico_enable_stdio_usb(${name} 1)
  pico_enable_stdio_uart(${name} 0)
  pico_add_extra_outputs(${name})
endforeach()
