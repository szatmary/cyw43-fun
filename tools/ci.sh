#!/bin/bash
# Builds everything from nothing: tools/ci.sh pico_w|pico2_w. Needs PICO_SDK_PATH. TLS in the chip is built too with
# BEARSSL_PATH and MICRO_ECC_PATH. The vectors of Wycheproof are checked with WYCHEPROOF_PATH,
# and TLS 1.3 gets random messages for a minute with FUZZ_CLANG, a clang with libFuzzer.
# Packed images are searched for the best setting of the encoder once; .cache/pack of the checkout remembers it.
# The tests of HomeKit, TLS and CCMP need the Python package cryptography, and on a Mac that of the virtual board pyserial too.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd) board=$1 out=$(mktemp -d)
python3 "$root/tools/gen_regs.py" --check
python3 "$root/tests/psm.py"
python3 "$root/tests/offline.py"
python3 "$root/tests/random_native.py"
python3 "$root/tests/http_native.py"
python3 "$root/tests/deflate_native.py"
python3 "$root/tests/mqtt_native.py"
python3 "$root/tests/ap_native.py"
python3 "$root/tests/mdns_native.py"
python3 "$root/tests/tcpip_native.py"
python3 "$root/tests/esphome_native.py"
python3 "$root/tests/homekit_native.py"
python3 "$root/tests/homekit_ble_native.py"
python3 "$root/tests/ccmp_native.py"
python3 "$root/tests/wpa_native.py"
python3 "$root/tests/virtual_native.py"
if [ "$(uname)" = Darwin ]; then
  board_of_pc=$(python3 "$root/tests/virtual/build.py" --out "$out/virtual")
  python3 "$root/tests/virtual/air.py" --board "$board_of_pc" -- "$root/tests/net.py" PORT tcp_client tcp_server bulk lengths many udp_ring poll dns
  python3 "$root/tests/virtual/air.py" --board "$board_of_pc" -- "$root/tests/virtual/full_queue.py" PORT
fi
python3 "$root/tests/join_native.py"
cmake -S "$root/examples" -B "$out/examples" -G Ninja -DPICO_BOARD=$board -DCYW_GUARD=1
cmake --build "$out/examples" --target all bt_echo
if [ -n "${BEARSSL_PATH:-}" ]; then
  python3 "$root/tests/tls_native.py"
  python3 "$root/tests/tls_client_native.py"
  python3 "$root/tests/hs_native.py"
  [ -z "${WYCHEPROOF_PATH:-}" ] || python3 "$root/tests/wycheproof.py"
  [ -z "${FUZZ_CLANG:-}" ] || python3 "$root/tests/hs_fuzz.py"
  cmake -S "$root/examples" -B "$out/tls" -G Ninja -DPICO_BOARD=$board -DCYW_GUARD=1 -DCYW_NET_TLS=ON -DCYW_NET_HTTP=ON -DCYW_NET_MQTT=ON \
    -DBEARSSL_PATH="$BEARSSL_PATH" -DMICRO_ECC_PATH="$MICRO_ECC_PATH"
  cmake --build "$out/tls" --target tls tls_test web_server
  for o in OFF ON; do
    cmake -S "$root/examples" -B "$out/tight_$o" -G Ninja -DPICO_BOARD=$board -DCYW_GUARD=1 -DCYW_NET_TIGHT=ON -DCYW_NET_BARE=$o -DCYW_NET_TLS=ON -DCYW_FIRMWARE_COMPRESSED=$o \
      -DCYW_NET_HTTP=ON -DBEARSSL_PATH="$BEARSSL_PATH" -DMICRO_ECC_PATH="$MICRO_ECC_PATH"
    cmake --build "$out/tight_$o" --target tls_test
  done
fi
cmake -S "$root/examples" -B "$out/bare" -G Ninja -DPICO_BOARD=$board -DCYW_GUARD=1 -DCYW_NET_BARE=ON -DCYW_NET_HTTP=ON -DCYW_NET_MQTT=ON
cmake --build "$out/bare" --target net_test
n=0
for o in "-DCYW_NET_AP=ON -DCYW_NET_REKEY=ON -DCYW_NET_HTTP=ON -DCYW_NET_HTTP_GZIP=ON -DCYW_NET_MDNS=ON -DCYW_FIRMWARE_COMPRESSED=ON" "-DCYW_NET_ESPHOME=ON" "-DCYW_NET_HOMEKIT=ON" \
  "-DCYW_BT_HOMEKIT=ON -DCYW_BT_BONDING=OFF" "-DCYW_BT_HOMEKIT=ON -DCYW_BT_BONDING=OFF -DCYW_NET_BLUETOOTH=ON" \
  "-DCYW_NET_ESPNOW=ON -DCYW_NET_MQTT=ON"; do
  cmake -S "$root/examples" -B "$out/option$((++n))" -G Ninja -DPICO_BOARD=$board -DCYW_GUARD=1 $o
  cmake --build "$out/option$n"
done
for o in "" -DALONE=ON "-DALONE=ON -DCYW_BT_CLASSIC=ON"; do
  cmake -S "$root/tests/wifi_bt" -B "$out/wifi_bt" -G Ninja -DPICO_BOARD=$board -DALONE=OFF -DCYW_BT_CLASSIC=OFF $o
  cmake --build "$out/wifi_bt"
done
cmake -S "$root/tests/wifi_bt/peer" -B "$out/bt_peer" -G Ninja -DPICO_BOARD=$board
cmake --build "$out/bt_peer"
python3 "$root/tools/new_project.py" "$out/blink" --board $board
cmake -S "$out/blink" -B "$out/blink/build" -G Ninja
cmake --build "$out/blink/build"
python3 "$root/tests/packed.py" "$out"
find "$out" -name '*.uf2' | sort
