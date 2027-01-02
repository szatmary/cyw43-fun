# Library cyw_store for the Pico, see cyw_store.h
include_guard(GLOBAL)
add_library(cyw_store INTERFACE)
target_sources(cyw_store INTERFACE ${CMAKE_CURRENT_LIST_DIR}/store.c)
target_include_directories(cyw_store INTERFACE ${CMAKE_CURRENT_LIST_DIR})
target_link_libraries(cyw_store INTERFACE pico_flash hardware_flash)
