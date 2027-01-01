# Library cyw_random for the Pico, see cyw_random.h. BLAKE2b is the one of firmware/crypto
include_guard(GLOBAL)
add_library(cyw_random INTERFACE)
target_sources(cyw_random INTERFACE ${CMAKE_CURRENT_LIST_DIR}/random.c ${CMAKE_CURRENT_LIST_DIR}/../../firmware/crypto/monocypher.c)
target_include_directories(cyw_random INTERFACE ${CMAKE_CURRENT_LIST_DIR})
target_link_libraries(cyw_random INTERFACE pico_stdlib)
