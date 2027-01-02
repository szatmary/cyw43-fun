# BearSSL and micro-ecc for the chip, and CYW_TLS_SOURCES and CYW_TLS_LIBRARIES: TLS for chip programs, see hs/hs.h and tls_client.h.
# Needs -DBEARSSL_PATH=/path/to/BearSSL -DMICRO_ECC_PATH=/path/to/micro-ecc
if(NOT EXISTS "${BEARSSL_PATH}/inc/bearssl.h")
  message(FATAL_ERROR "cyw43-fun: TLS needs BearSSL (https://www.bearssl.org). Set BEARSSL_PATH to its folder.")
endif()
set(CYW_TLS_DIR ${CMAKE_CURRENT_LIST_DIR})
file(GLOB CYW_TLS_SOURCES ${CYW_TLS_DIR}/hs/*.c)
list(APPEND CYW_TLS_SOURCES ${CYW_TLS_DIR}/tls_client.c ${CYW_TLS_DIR}/certificates.c ${CYW_TLS_DIR}/ec.c
  ${CYW_TLS_DIR}/rsa.c ${CYW_TLS_DIR}/key.c ${CYW_TLS_DIR}/aead.c ${CYW_TLS_DIR}/tls_record.c ${CYW_TLS_DIR}/rom_crypto.c)
set(CYW_TLS_LIBRARIES chip_bearssl chip_ecc cyw_crypto)
include(${CYW_TLS_DIR}/../crypto/crypto.cmake)
include(${CYW_TLS_DIR}/../crypto/ecc.cmake)
if(TARGET chip_bearssl)
  return()
endif()
file(GLOB_RECURSE bear ${BEARSSL_PATH}/src/*.c)
# Without its random numbers, and SHA-256 and AES come from the ROM of the chip, see rom_crypto.c
list(FILTER bear EXCLUDE REGEX "/(sysrng|sha2small|aes_common|aes_big_enc)[.]c$")
cyw_add_library(chip_bearssl SOURCES ${bear} INCLUDES ${CYW_TLS_DIR} ${CYW_TLS_DIR}/hs ${BEARSSL_PATH}/inc ${BEARSSL_PATH}/src
  OPTIONS -DBR_USE_UNIX_TIME=0 -DBR_USE_URANDOM=0 -Os)
unset(bear)
