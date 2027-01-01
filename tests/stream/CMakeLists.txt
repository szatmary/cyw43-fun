# The program of tests/stream.py
include(${CYW_ROOT}/modules/net/net.cmake)
add_executable(stream_test main.c board_net.c board_stream.c)
target_link_libraries(stream_test cyw_net hardware_watchdog)
pico_enable_stdio_usb(stream_test 1)
pico_enable_stdio_uart(stream_test 0)
pico_add_extra_outputs(stream_test)
