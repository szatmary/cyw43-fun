// SPDX-License-Identifier: MIT
// TLS 1.2 client connections that run in the Wi-Fi chip, CMake option CYW_NET_TLS. The Pico sees plain text only.
//
//   int fd = cyw_socket(AF_INET, SOCK_STREAM, 0);
//   cyw_setsockopt(fd, SOL_TLS, TLS_HOSTNAME, "example.com", strlen("example.com"));  // before connect
//   cyw_connect(fd, ...);  cyw_send(...);  cyw_recv(...);  cyw_closesocket(fd);
//
// http_open() does the same for https://, and mqtt_open() with the option tls_name.
//
// The certificate of the server is always checked: for this name, for its dates, and up to a root that the Pico trusts. Only
// cyw_tls_on_verify() can allow others. cyw_connect(), and the calls of HTTP and MQTT that wait, fail with errno
//   ENXIO    the certificate is for another name
//   ESTALE   it is too old, or not valid yet
//   EPERM    no root that we trust has signed it. tls_roots.h has twelve of the web; roots.py can add others
//   EBADMSG  a signature is wrong or the certificate is malformed. Later: a record was changed on its way
//   ETIME    the chip does not know the time, see cyw_tls_time()
//   EPROTO   the server speaks no version of TLS that is allowed with a cipher that we know, or breaks the rules
//   ENOBUFS  while it waits for data: other connections have all memory for records, and the program does not read them. This
//            one goes on when it does. Only with CYW_NET_TIGHT and CYW_NET_BARE
//   ETIMEDOUT, ECONNRESET and the others of sockets
//
// The chip keeps the keys of the last two servers to connect faster the next time. The certificate is not looked at
// again then, so they are used for 24 hours at most, and not after the end of a certificate of the server.
//
// cyw_net_chip_read_health() tells the number that BearSSL has for the last error: tls_error.
//
// cyw_setsockopt() fails with ENFILE if CYW_NET_TLS_CONNECTIONS are in use, also by a socket that has failed
// and is not closed yet, and with EIO if the Pico's oscillator gives no random numbers.
// cyw_recv() and cyw_poll() only know of data that is checked. cyw_recv() gives 0 only after the goodbye of the server. A connection that ends without one fails with
// ECONNRESET: somebody else may have cut it. cyw_shutdown() cannot end only our side and fails with EOPNOTSUPP.
//
// The chip asks the Pico for roots, and for the decision of cyw_tls_on_verify(), while it connects. Every call that looks at
// a socket answers, for all sockets. So with cyw_nonblock() call cyw_poll() or others often.
#pragma once
#include "cyw_net.h"
#include "tls_verify.h"
#include "tls_root.h"
#ifdef __cplusplus
extern "C" {
#endif

// Trusts these roots and no others, in place of those of the web in tls_roots.h. For connections from now on.
// The table must stay; roots.py shows how to make one
void cyw_tls_roots(const tls_root_t *roots, uint32_t count);

// The program decides about the server of one connection: to accept only a known key, or a device that signs its own
// certificate. Call it after TLS_HOSTNAME and before cyw_connect(), else EINVAL. NULL = only our own check counts, as without
// it. http_open_verify() and the option tls_verify of mqtt_open() do the same.
//
//   static int only_my_server(void *arg, int first_fault, const uint8_t key_hash[32]) {
//       return memcmp(key_hash, arg, 32) ? EPERM : 0;
//   }
//   cyw_tls_on_verify(fd, only_my_server, (void *)its_key_hash);
//
// verify() returns 0 to go on, or the errno for cyw_connect(). It gets
//   key_hash     SHA-256 of the server's public key. The server has to prove that it has this key, whatever verify() says:
//                openssl x509 -in server.pem -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256
//   first_fault  what our own check has found, 0 = nothing: ENXIO, ESTALE, EPERM or EBADMSG, as above. Return it if you only
//                want to add a condition
// Never return 0 because of the kind of the fault: each one except ESTALE may hide that nobody trusted has signed.
//
// It is called inside of a call that looks at a socket, and must not use sockets itself. The handshake has 15 s for all.
// Before the chip goes on with an old session it asks too, with what it knew then. If that is refused, there is a full
// handshake and verify() is called a second time. So a new key and a new hash at the same time work at once
int cyw_tls_on_verify(int fd, cyw_tls_verify_t verify, void *arg);

// The oldest version of TLS that connections may use: TLS_1_2_VERSION, which is what they do without this call, or
// TLS_1_3_VERSION. A server that only has an older one is refused with EPROTO, and nobody on the way can make the two sides
// agree on less. This is for the sockets that get TLS_HOSTNAME from now on, also those of HTTP and MQTT; one socket can get
// another value after TLS_HOSTNAME with cyw_setsockopt(fd, SOL_TLS, TLS_MIN_VERSION, &version, sizeof(int)). EINVAL for
// other values. Today TLS 1.3 is used only when it is the oldest that is allowed
int cyw_tls_min_version(int version);

// The chip asks a time server as soon as it has an address, and connections wait for the answer for up to 5 s: pool.ntp.org,
// the CMake option CYW_NET_TIME_SERVER, or what cyw_net_time_server() in cyw_net.h says. Without such a server tell it the Unix
// time, after cyw_net_start(). EINVAL if that is before 2026
int cyw_tls_time(uint32_t now);

#ifdef __cplusplus
}
#endif
