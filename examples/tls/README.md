# TLS offload

Downloads web pages over HTTPS. HTTP, TLS 1.2, TCP and the check of the certificate run in the Wi-Fi chip alongside its firmware, with [`modules/net`](../../modules/net); the program on the Pico only has a file descriptor with the plain text, see [cyw_http.h](../../modules/net/http/cyw_http.h). For other protocols over TLS use a socket, see [cyw_tls.h](../../modules/net/tls/cyw_tls.h), or [MQTT](../../modules/net/mqtt/cyw_mqtt.h).

## Building

`-DCYW_NET_TLS=ON -DCYW_NET_HTTP=ON`, and the paths to [BearSSL](https://www.bearssl.org) and [micro-ecc](https://github.com/kmackay/micro-ecc): `-DBEARSSL_PATH=/path/to/BearSSL -DMICRO_ECC_PATH=/path/to/micro-ecc`. Tested with commits 7bea48e and 13d27b5. The commands on USB are listed at the top of `main.c`.

## Details

- **Certificates:** the 10 trusted root certificates are in `modules/net/tls/tls_roots.h`; `roots.py` next to it generates that file. A site with another root fails with `EPERM`. To trust others, call `cyw_tls_roots()`.
- **Time:** the chip asks `pool.ntp.org`. Without an answer nothing is downloaded.
- **Headers:** a website that sends more than 2 KB of headers fails with `EMSGSIZE`; build with `-DHTTP_HEAD_MAX=3072` for those.
- **Speed and memory:** see [DESIGN.md](../../modules/net/DESIGN.md#tls).
- **Test:** on a Pico W, a text of 222 KB from www.rfc-editor.org in 2.3 to 4.2 s with the connection; the chip has 54 KB free then. `tests/tls.py` tests TLS itself, with good and bad certificates.
- The chip has the whole network: lwIP on the Pico cannot be used next to it.
