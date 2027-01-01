add_executable(tls main.c)
target_link_libraries(tls cyw_net)
pico_enable_stdio_usb(tls 1)
# Nothing is connected to its input, and that puts a wrong character before the first command
pico_enable_stdio_uart(tls 0)
pico_add_extra_outputs(tls)
