#!/bin/bash
# Builds everything from nothing: tools/ci.sh pico_w|pico2_w. Needs PICO_SDK_PATH. The
# Thread example is built too if OPENTHREAD_PATH is set, the Zigbee one with AVR_ZIGBEE_PATH,
# TLS in the chip with BEARSSL_PATH and MICRO_ECC_PATH, the Matter one with MATTER_C_PATH (and OPENTHREAD_PATH).
# The tests of HomeKit, TLS and CCMP need the Python package cryptography. wifi_bare needs lib/mbedtls in pico-sdk, or PICO_MBEDTLS_PATH.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd) board=$1 out=$(mktemp -d)
python3 "$root/tools/gen_regs.py" --check
python3 "$root/tests/psm.py"
python3 "$root/tests/offline.py"
python3 "$root/tests/http_native.py"
python3 "$root/tests/mqtt_native.py"
python3 "$root/tests/ap_native.py"
python3 "$root/tests/mdns_native.py"
python3 "$root/tests/tcpip_native.py"
python3 "$root/tests/esphome_native.py"
python3 "$root/tests/homekit_native.py"
python3 "$root/tests/homekit_ble_native.py"
python3 "$root/tests/elrs.py"
python3 "$root/tests/ccmp_native.py"
python3 "$root/tests/wpa_native.py"
cmake -S "$root/examples" -B "$out/examples" -G Ninja -DPICO_BOARD=$board -DCYW_GUARD=1 ${OPENTHREAD_PATH:+-DOPENTHREAD_PATH="$OPENTHREAD_PATH"} \
  ${AVR_ZIGBEE_PATH:+-DAVR_ZIGBEE_PATH="$AVR_ZIGBEE_PATH"}
cmake --build "$out/examples" --target all bluetooth bt_echo ${OPENTHREAD_PATH:+thread}
if [ -n "${BEARSSL_PATH:-}" ]; then
  python3 "$root/tests/tls_native.py"
  cmake -S "$root/examples" -B "$out/tls" -G Ninja -DPICO_BOARD=$board -DCYW_GUARD=1 -DCYW_NET_TLS=ON -DCYW_NET_HTTP=ON -DCYW_NET_MQTT=ON \
    -DBEARSSL_PATH="$BEARSSL_PATH" -DMICRO_ECC_PATH="$MICRO_ECC_PATH"
  cmake --build "$out/tls" --target tls tls_test web_server
fi
cmake -S "$root/examples" -B "$out/bare" -G Ninja -DPICO_BOARD=$board -DCYW_GUARD=1 -DCYW_NET_BARE=ON -DCYW_NET_HTTP=ON -DCYW_NET_MQTT=ON
cmake --build "$out/bare" --target net_test
n=0
for o in "-DCYW_NET_AP=ON -DCYW_NET_REKEY=ON -DCYW_NET_HTTP=ON -DCYW_NET_MDNS=ON -DCYW_FIRMWARE_COMPRESSED=ON" "-DCYW_NET_ESPHOME=ON" "-DCYW_NET_HOMEKIT=ON" \
  "-DCYW_BT_HOMEKIT=ON -DCYW_BT_BONDING=OFF" "-DCYW_BT_HOMEKIT=ON -DCYW_BT_BONDING=OFF -DCYW_NET_BLUETOOTH=ON" \
  "-DCYW_NET_ESPNOW=ON -DCYW_NET_MQTT=ON"; do
  cmake -S "$root/examples" -B "$out/option$((++n))" -G Ninja -DPICO_BOARD=$board -DCYW_GUARD=1 $o
  cmake --build "$out/option$n"
done
if [ -n "${MATTER_C_PATH:-}" ]; then
  cmake -S "$root/examples/matter" -B "$out/matter" -G Ninja -DPICO_BOARD=$board -DOPENTHREAD_PATH="$OPENTHREAD_PATH" -DMATTER_C_PATH="$MATTER_C_PATH"
  cmake --build "$out/matter"
fi
for o in "" -DALONE=ON "-DALONE=ON -DCYW_BT_CLASSIC=ON"; do
  cmake -S "$root/tests/wifi_bt" -B "$out/wifi_bt" -G Ninja -DPICO_BOARD=$board -DALONE=OFF -DCYW_BT_CLASSIC=OFF $o
  cmake --build "$out/wifi_bt"
done
cmake -S "$root/tests/wifi_bt/peer" -B "$out/bt_peer" -G Ninja -DPICO_BOARD=$board
cmake --build "$out/bt_peer"
cmake -S "$root/examples" -B "$out/no_psm" -G Ninja -DPICO_BOARD=$board -DCYW_154_PSM=OFF
cmake --build "$out/no_psm" --target ieee802154 sniffer
python3 "$root/tools/new_project.py" "$out/blink" --board $board
cmake -S "$out/blink" -B "$out/blink/build" -G Ninja
cmake --build "$out/blink/build"
find "$out" -name '*.uf2' | sort
