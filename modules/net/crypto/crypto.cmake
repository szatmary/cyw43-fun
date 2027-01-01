# Library cyw_crypto for chip programs: cyw_add_program(... LIBRARIES cyw_crypto)
#   monocypher.h           ChaCha20-Poly1305, X25519, Poly1305, BLAKE2b
#   monocypher-ed25519.h   Ed25519, SHA-512, HMAC and HKDF with it
#   crypto_slices.h        X25519 and Ed25519 in slices of a few ms
#   crypto_random.h        random numbers for keys
#   sha256.h               SHA-256 and HKDF with it, calculated by the chip's ROM
# Monocypher is https://github.com/LoupVaillant/Monocypher at 00264d3760640524f3a542d5f14d514169ac4471, unchanged.
# -Os costs little speed here, and the linker drops the functions nobody uses.
# crypto_slices.c contains monocypher.c.
include_guard(GLOBAL)
set(dir ${CMAKE_CURRENT_LIST_DIR})
cyw_add_library(cyw_crypto SOURCES ${dir}/crypto_slices.c ${dir}/monocypher-ed25519.c ${dir}/crypto_random.c
  ${dir}/sha256.c ${dir}/sha256_rom.c INCLUDES ${dir} ${CYW_ROOT}/chip ${CYW_ROOT}/include OPTIONS -Os)
unset(dir)
