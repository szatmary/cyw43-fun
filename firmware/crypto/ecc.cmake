# Library chip_ecc for chip programs: micro-ecc, see ecc.h. Needs -DMICRO_ECC_PATH=/path/to/micro-ecc, and side_pause() of
# firmware/base/side.c
include_guard(GLOBAL)
if(NOT EXISTS "${MICRO_ECC_PATH}/uECC.c")
  message(FATAL_ERROR "cyw43-fun: WPA3 and TLS need micro-ecc (https://github.com/kmackay/micro-ecc). Set MICRO_ECC_PATH to its folder.")
endif()
cyw_add_library(chip_ecc SOURCES ${CMAKE_CURRENT_LIST_DIR}/ecc.c INCLUDES ${MICRO_ECC_PATH} OPTIONS -Os)
