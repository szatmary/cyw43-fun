#!/bin/bash
# Builds everything from nothing and runs all tests that need no board: tools/ci.sh pico_w|pico2_w [--without NAME ...]
# Needs PICO_SDK_PATH, BEARSSL_PATH and MICRO_ECC_PATH, the vectors of Wycheproof in WYCHEPROOF_PATH, a clang with libFuzzer in
# FUZZ_CLANG, Mosquitto in PATH, and the Python packages cryptography, pyserial, aioesphomeapi, unicorn and bumble: docs/tests.md
# says what for. If one is missing it stops with an error, before any test.
# --without names what the caller wants to do without: aioesphomeapi, unicorn, bumble, mosquitto, tls, wycheproof, fuzz. The last lines
# list every test that was left out, so that a test that did not run cannot look like one that passed.
# Packed images are searched for the best setting of the encoder once; .cache/pack of the checkout remembers it.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd) board=${1:?pico_w or pico2_w} out=$(mktemp -d)
shift
without=" "
if [ $# -gt 0 ]; then
  [ "$1" = --without ] && [ $# -gt 1 ] || { echo "tools/ci.sh: after the board only --without NAME ..." >&2; exit 2; }
  shift
  without=" $* "
fi
: > "$out/left_out"
: > "$out/may_skip"  # how tests made with unittest say that they skip a case for something the caller does without

left_out() {  # what, why
  echo "$1: $2" >> "$out/left_out"
}

wanted() {  # false: the caller does without it
  case "$without" in *" $1 "*) return 1 ;; esac
}

# name, the tests that need it, the reason with which unittest skips a case for it, a command that tells whether it is there
need() {
  local name=$1 tests=$2 skip=$3
  shift 3
  known="${known:-} $name"
  if ! wanted "$name"; then
    left_out "$tests" "--without $name"
    [ -z "$skip" ] || echo "$skip" >> "$out/may_skip"
  elif ! "$@" > /dev/null 2>&1; then
    echo "tools/ci.sh: $name is missing, and $tests need it. Get it, or do without these tests: --without $name" >&2
    exit 1
  fi
}

package() {
  python3 -c "import $1"
}

tls_paths() {
  [ -f "${BEARSSL_PATH:-}/inc/bearssl.h" ]
}

vectors() {  # they are for TLS, so nobody misses them without it
  ! wanted tls || [ -d "${WYCHEPROOF_PATH:-}/testvectors_v1" ]
}

fuzz_clang() {
  ! wanted tls || [ -x "${FUZZ_CLANG:-}" ]
}

[ -f "${MICRO_ECC_PATH:-}/uECC.h" ] || { echo "tools/ci.sh: MICRO_ECC_PATH must be the folder of micro-ecc, for WPA3 and TLS" >&2; exit 1; }
need aioesphomeapi "30 cases of tests/esphome_native.py" "needs aioesphomeapi" package aioesphomeapi
need unicorn "tests/emulate.py, tests/hs_chip.py, tests/bt_pairing.py and tests/homekit_ble.py" "" package unicorn
need bumble "tests/bt_pairing.py and tests/homekit_ble.py" "" package bumble
need mosquitto "the cases of tests/mqtt_native.py against Mosquitto" "mosquitto is not in PATH" command -v mosquitto
need tls "tests/tls_native.py, tests/tls_client_native.py, tests/hs_native.py, tests/wycheproof.py, tests/hs_fuzz.py and all builds with TLS, which want BEARSSL_PATH," "" tls_paths
need wycheproof "tests/wycheproof.py, which wants a copy of the vectors in WYCHEPROOF_PATH," "" vectors
need fuzz "tests/hs_fuzz.py, which wants a clang with libFuzzer in FUZZ_CLANG," "" fuzz_clang
for name in $without; do
  case " $known " in *" $name "*) ;; *) echo "tools/ci.sh: --without $name is not known. Known:$known" >&2; exit 2 ;; esac
done

unit() {  # a test made with unittest. It may skip cases only for what the caller does without
  python3 "$root/tests/$1" --verbose 2>&1 | tee "$out/test.log"
  sed -n "s/.* \.\.\. skipped .\(.*\).$/\1/p" "$out/test.log" | sort -u > "$out/skipped"
  if grep -v -x -F -f "$out/may_skip" "$out/skipped" > "$out/not_allowed"; then
    echo "tools/ci.sh: tests/$1 skipped cases: $(tr '\n' ';' < "$out/not_allowed")" >&2
    exit 1
  fi
}

emulated() {  # a test that runs a built chip program in an emulator against Bumble, its build folder
  if wanted unicorn && wanted bumble; then
    python3 "$root/tests/$1" "$2"
  fi
}

python3 "$root/tools/gen_regs.py" --check
python3 "$root/tools/vendor_tables.py" --check "$PICO_SDK_PATH"
python3 "$root/tests/psm.py"
unit offline.py
python3 "$root/tests/random_native.py"
unit http_native.py
unit mqtt_native.py
unit ap_native.py
unit mdns_native.py
unit tcpip_native.py
unit esphome_native.py
unit homekit_native.py
unit homekit_ble_native.py
python3 "$root/tests/ccmp_native.py"
python3 "$root/tests/wpa_native.py"
unit sae_native.py
unit virtual_native.py
if [ "$(uname)" = Darwin ]; then
  board_of_pc=$(python3 "$root/tests/virtual/build.py" --out "$out/virtual")
  python3 "$root/tests/virtual/air.py" --board "$board_of_pc" -- "$root/tests/net.py" PORT tcp_client tcp_server bulk lengths many udp_ring poll dns
  python3 "$root/tests/virtual/air.py" --board "$board_of_pc" --trouble ahead=5 -- "$root/tests/net.py" PORT bulk
  # frames that break off, and the board stops if the DMA writes where it must not
  python3 "$root/tests/virtual/air.py" --board "$(python3 "$root/tests/virtual/build.py" --sanitize --out "$out/virtual_sanitize")" \
    --trouble cut=20 -- "$root/tests/net.py" PORT bulk
  python3 "$root/tests/virtual/air.py" --board "$board_of_pc" --trouble slow=100 -- "$root/tests/net.py" PORT bulk  # all at 6 Mb/s
  python3 "$root/tests/virtual/air.py" --board "$board_of_pc" -- "$root/tests/virtual/full_queue.py" PORT
  python3 "$root/tests/virtual/air.py" --board "$board_of_pc" -- "$root/tests/virtual/stranger.py" PORT
  python3 "$root/tests/virtual/air.py" --board "$board_of_pc" -- "$root/tests/virtual/new_keys.py" PORT
  python3 "$root/tests/virtual/air.py" --boards 3 \
    --board "$(python3 "$root/tests/virtual/build.py" --sanitize --out "$out/virtual_ap" -DCYW_NET_AP=1 -DCYW_NET_HTTP=1)" -- \
    "$root/tests/ap.py" PORT PORT2 --third PORT3 join tcp udp http asleep between wrong_password leave vanishes
  python3 "$root/tests/virtual/air.py" --board "$(python3 "$root/tests/virtual/build.py" --out "$out/virtual_mdns" -DCYW_NET_MDNS=1)" -- \
    "$root/tests/mdns.py" PORT --seconds 3
  python3 "$root/tests/virtual/air.py" --boards 2 \
    --board "$(python3 "$root/tests/virtual/build.py" --out "$out/virtual_espnow" -DCYW_NET_ESPNOW=1 -DCYW_NET_AP=1)" -- "$root/tests/espnow.py" PORT PORT2
  python3 "$root/tests/virtual/at_once.py" --board "$board_of_pc" --rounds 1 --end board
  python3 "$root/tests/virtual/last_words.py" --board "$board_of_pc"
else
  left_out "tests/net.py, tests/ap.py, tests/virtual/full_queue.py, stranger.py and new_keys.py with virtual boards" "tests/virtual/build.py needs a Mac"
fi
python3 "$root/tests/join_native.py"
python3 "$root/tests/doze_native.py"
python3 "$root/tests/queue_native.py"
cmake -S "$root/examples" -B "$out/examples" -G Ninja -DPICO_BOARD=$board -DCYW_GUARD=1
cmake --build "$out/examples" --target all bt_echo
if wanted unicorn; then
  python3 "$root/tests/emulate.py" "$out/examples"
fi
if wanted tls; then
  unit tls_native.py
  unit tls_client_native.py
  unit hs_native.py
  if wanted unicorn; then
    python3 "$root/tests/hs_chip.py"
  fi
  if wanted wycheproof; then
    unit wycheproof.py
  fi
  if wanted fuzz; then
    python3 "$root/tests/hs_fuzz.py"
  fi
  cmake -S "$root/examples" -B "$out/tls" -G Ninja -DPICO_BOARD=$board -DCYW_GUARD=1 -DCYW_NET_TLS=ON -DCYW_NET_HTTP=ON -DCYW_NET_MQTT=ON \
    -DBEARSSL_PATH="$BEARSSL_PATH" -DMICRO_ECC_PATH="$MICRO_ECC_PATH"
  cmake --build "$out/tls" --target tls tls_test web_server
  for o in OFF ON; do
    cmake -S "$root/examples" -B "$out/tight_$o" -G Ninja -DPICO_BOARD=$board -DCYW_GUARD=1 -DCYW_NET_TIGHT=ON -DCYW_NET_BARE=$o -DCYW_NET_TLS=ON -DCYW_FIRMWARE_COMPRESSED=$o \
      -DCYW_NET_HTTP=ON -DBEARSSL_PATH="$BEARSSL_PATH" -DMICRO_ECC_PATH="$MICRO_ECC_PATH"
    cmake --build "$out/tight_$o" --target tls_test tls web_server
  done
fi
cmake -S "$root/examples" -B "$out/bare" -G Ninja -DPICO_BOARD=$board -DCYW_GUARD=1 -DCYW_NET_BARE=ON -DCYW_NET_HTTP=ON -DCYW_NET_MQTT=ON \
  -DMICRO_ECC_PATH="$MICRO_ECC_PATH"
cmake --build "$out/bare" --target net_test web_server
cmake -S "$root/examples" -B "$out/bare_bt" -G Ninja -DPICO_BOARD=$board -DCYW_GUARD=1 -DCYW_NET_BARE=ON -DCYW_NET_TIGHT=ON -DCYW_NET_BLUETOOTH=ON
cmake --build "$out/bare_bt" --target net_test  # for tests/bt_own.py
n=0
for o in "-DCYW_NET_AP=ON -DCYW_NET_REKEY=ON -DCYW_NET_HTTP=ON -DCYW_NET_MDNS=ON -DCYW_FIRMWARE_COMPRESSED=ON" "-DCYW_NET_ESPHOME=ON" "-DCYW_NET_HOMEKIT=ON" \
  "-DCYW_BT_HOMEKIT=ON -DCYW_BT_BONDING=OFF" "-DCYW_BT_HOMEKIT=ON -DCYW_BT_BONDING=OFF -DCYW_NET_BLUETOOTH=ON" \
  "-DCYW_NET_ESPNOW=ON -DCYW_NET_MQTT=ON"; do
  cmake -S "$root/examples" -B "$out/option$((++n))" -G Ninja -DPICO_BOARD=$board -DCYW_GUARD=1 $o
  cmake --build "$out/option$n"
done
emulated homekit_ble.py "$out/option4"  # CYW_BT_HOMEKIT without Wi-Fi
for o in "" -DALONE=ON "-DALONE=ON -DCYW_BT_CLASSIC=ON"; do
  cmake -S "$root/tests/wifi_bt" -B "$out/wifi_bt" -G Ninja -DPICO_BOARD=$board -DALONE=OFF -DCYW_BT_CLASSIC=OFF $o
  cmake --build "$out/wifi_bt"
done
emulated bt_pairing.py "$out/wifi_bt"
cmake -S "$root/tests/wifi_bt/peer" -B "$out/bt_peer" -G Ninja -DPICO_BOARD=$board
cmake --build "$out/bt_peer"
python3 "$root/tools/new_project.py" "$out/blink" --board $board
cmake -S "$out/blink" -B "$out/blink/build" -G Ninja
cmake --build "$out/blink/build"
python3 "$root/tests/packed.py" "$out"
find "$out" -name '*.uf2' | sort
if [ -s "$out/left_out" ]; then
  echo "Left out:"
  sed "s/^/  /" "$out/left_out"
else
  echo "Nothing was left out."
fi
