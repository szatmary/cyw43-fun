# Library cyw_crypto for chip programs: cyw_add_program(... LIBRARIES cyw_crypto)
#   monocypher.h           ChaCha20-Poly1305, X25519, Poly1305, BLAKE2b
#   monocypher-ed25519.h   Ed25519, SHA-512, HMAC and HKDF with it
#   crypto_slices.h        X25519 and Ed25519 in slices of a few ms
#   crypto_random.h        random numbers for keys
#   sha256.h               SHA-256 and HKDF with it, calculated by the chip's ROM
#   hash.h                 SHA-256, SHA-384 and SHA-512 behind one type, with HMAC
# Monocypher is https://github.com/LoupVaillant/Monocypher at 00264d3760640524f3a542d5f14d514169ac4471, unchanged.
# -Os costs little speed here, and the linker drops the functions nobody uses.
# crypto_slices.c contains monocypher.c.
include_guard(GLOBAL)
set(crypto_dir ${CMAKE_CURRENT_LIST_DIR})
cyw_add_library(cyw_crypto SOURCES ${crypto_dir}/crypto_slices.c ${crypto_dir}/monocypher-ed25519.c ${crypto_dir}/crypto_random.c
  ${crypto_dir}/sha256.c ${crypto_dir}/sha256_rom.c ${crypto_dir}/hash.c INCLUDES ${crypto_dir} OPTIONS -Os)
unset(crypto_dir)
