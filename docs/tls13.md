# TLS 1.3 with a handshake of our own

In the chip with `CYW_NET_TIGHT`, for the connections that allow nothing older: `cyw_tls_min_version(TLS_1_3_VERSION)`, or the socket
option `TLS_MIN_VERSION`. All others are still TLS 1.2 on BearSSL, see [protocols.md](protocols.md#tls), until that is in this handshake
too. "Measured" means on this PC, "board" on a Pico W, "emulator" that instructions were counted and the time calculated from them.

What is ours: the protocol, its states and its parsers. Ciphers, hashes and curves are published implementations. Certificates are
always checked up to a root, unless the program decides itself, and an error always ends the connection.

## State

| | |
|---|---|
| X25519 and P-256, AES-128-GCM, AES-256-GCM, ChaCha20 | works with OpenSSL 4.1.1 and with eight public servers, one connection each |
| certificates with P-256, P-384 and RSA 2048 to 4096, ECDSA and RSA-PSS in the handshake | works. Certificates signed with PSS: no, we do not offer it |
| HelloRetryRequest with another curve, a cookie, or both | works |
| request for a certificate of ours | answered with "none" |
| new keys (KeyUpdate), both directions | work, on the PC with a server of our own, in the chip with the program of OpenSSL |
| sessions (PSK with a new key exchange) | work with OpenSSL, also after a HelloRetryRequest |
| records of TLS 1.3 | `tls_record.c`, in the chip. In the tests of the handshake on the PC Python makes them |
| in the chip | `tls_tight.c` carries it, see [In the chip](#in-the-chip) |
| the program decides about a certificate (`tls_decide_t`) | works, also for old sessions |
| own check of certificates | missing |
| the server's side | works on the PC with OpenSSL, curl (LibreSSL), Python and our own client, see [Server](#server). Not in the chip yet |

## Parts

`firmware/tls/hs`:

| | |
|---|---|
| `hs.c` | the client: its states and the messages until Finished |
| `server.c` | the server: the same for the other side, and its tickets |
| `common.c` | what both have: numbers of messages and extensions, what we offer, lists of extensions, how messages are cut out of what comes |
| `later.c` | what a connection keeps, and the messages after the handshake |
| `session.c` | the tickets of the last two servers |
| `schedule.c` | transcript, HKDF, all secrets |
| `curve.c` | key exchange, a thin layer: P-256 on micro-ecc, X25519 on `crypto_slices.h` |
| `chain.c` | the certificates of the server, through `../certificates.c` as with TLS 1.2, and its signature |
| `wire.h` | reading and writing numbers and lists. A read over the end makes all that follows bad, so a parser cannot forget a check |

### No records in the handshake

`hs_take(level, bytes)` takes messages, cut in any way, and gives messages (`send()`) and traffic secrets (`secret()`) to whoever carries
them. It knows three levels: plain, handshake, application. So each carrier keeps what is special to it:

| | TLS | DTLS 1.3 | QUIC |
|---|---|---|---|
| carries messages in | records | records with number and offset, repeats, ACK | CRYPTO frames, repeats, ACK |
| keys from the secret | "key", "iv" | the same and "sn", labels begin with `dtls13` | "quic key", "quic iv", "quic hp" |
| session ID for middleboxes | yes | no | not allowed |
| ChangeCipherSpec, alerts | records | alerts | CONNECTION_CLOSE |
| still to add to the handshake | | the prefix of the labels, the version number, and a cookie in the old place | its transport parameters as an extension, ALPN, no KeyUpdate |

A message of another level than the expected one is refused. That also covers a record that goes on after the message that ends its keys.

### Steps

There are no steps in the state machine. As today it runs on the stack of `tls_work.c`, and long calculations call `side_pause()`.
What a step would have to keep is inside of micro-ecc and BearSSL, which can only be cut in this way.

Instructions in the emulator. The time assumes 3.07 cycles for each, so that the check of a P-256 signature takes the 63 ms that a board
needed before it had pauses; SHA-256 of the ROM is added with its 68 cycles per byte. The longest stretch is the one without `side_pause()`.

| ms, calculated | X25519, chain with P-256 | retry with P-256, chain with P-384, SHA-384 | X25519, chain with RSA-4096 and 2048 |
|---|---:|---:|---:|
| ClientHello, makes a key | 44 | 44 | 44 |
| HelloRetryRequest, makes another | | 51 | |
| ServerHello, shared secret | 48 | 71 | 48 |
| Certificate | 88 | 352 | 213 |
| CertificateVerify | 84 | 84 | 38 |
| Finished | 7 | 31 | 7 |
| **all** | **271** | **634** | **351** |
| longest stretch | 8 | 31 | 34 |
| **all, with an old session** | **104** | **152** | **104** |

- **Pauses** are in P-384, RSA and P-256, also with TLS 1.2. P-256 takes micro-ecc's slower form for that (`uECC_P256_MONTGOMERY 0` in
  `ecc.c`), which calls a function of the curve after each multiplication: 78 instead of 63 ms for the check of a signature, 1.1 KB
  less code, and 2 ms in one piece. Not on a board yet.
- **X25519 in slices** (decided 2027-01-02): micro-ecc's takes 28 ms in one piece and has no place for a pause, and a server does two
  of them for each client that connects, while TCP and the other sockets wait. So `curve.c` takes the one of `crypto_slices.h`
  (Monocypher's arithmetic, which HomeKit uses already): pieces of at most 5 ms with a pause after each, also after the last. The
  price is 44 instead of 28 ms for each, about 30 ms in a handshake, and 3.8 KB of code (47294 instead of 43454 bytes for TLS 1.3
  alone). BearSSL's handshake of TLS 1.2 uses the same through `ec.c`. A place for a pause in micro-ecc's X25519 would give the
  pauses without that price; it is not ours to change from here.
- **Longer than a few ms in one piece:** the secrets with SHA-384, 22 to 31 ms (Monocypher's SHA-512 is slow on this chip), and reading
  a certificate signed with RSA-4096, for which BearSSL takes up to 34 ms if all of it comes at once. With our own firmware the radio
  goes on meanwhile; what waits is TCP and the other sockets.
- The second key after a HelloRetryRequest is the price for sending only X25519 at first. A share for P-256 in each ClientHello would
  cost that time in every connection, and all eight public servers took X25519.

## Building blocks

| | |
|---|---|
| there | SHA-256 (ROM), ECDSA and key exchange (micro-ecc), RSA (`rsa.h`), ChaCha20, AES-GCM |
| SHA-384, SHA-512, HMAC | `firmware/crypto/hash.h`: one type for the three hashes. SHA-256 is `sha256.h` with the ROM, the other two are Monocypher's SHA-512, which Ed25519 needed already; SHA-384 is the same function with another start, cut to 48 bytes. No second implementation, and WPA3 and certificates use the same |
| signatures | `firmware/tls/key.h`: ECDSA in strict DER, PKCS #1 v1.5 and PSS, ours, on micro-ecc and `rsa.h`. PKCS #1 is checked by making the whole block that must come out and comparing it, so nothing is parsed |
| HKDF, transcript | ours, on `hash.h`. Both hashes run until the server has chosen one, so ClientHello need not be kept |
| certificates without BearSSL | missing, see [below](#certificates). It is the last thing that BearSSL does for this handshake |

The handshake itself names no type of BearSSL any more: `hs/chain.h` gives the key of the server as `tls_key_t`, and the faults of
the check as `hs_fault_t`. Only `certificates.c` knows BearSSL.

Monocypher's SHA-512 is slower on this chip than BearSSL's: a handshake with SHA-384 takes 20 to 40 ms more (emulator, with
micro-ecc's X25519 in both: 625 in place of 584 ms with P-384 and a retry, 124 in place of 104 ms with an old session). Those with
SHA-256 do not change.

### What stays of BearSSL

Code and constants in bytes, compiled as for the chip and linked without the rest of the program (`tests/hs_chip.py`):

| | TLS 1.2 today | 1.3 alone | both |
|---|---:|---:|---:|
| BearSSL | 26025 | 14677 | 26591 |
| micro-ecc | 10836 | 10964 | 10964 |
| our handshake | | 7693 | 7693 |
| `tls_client.c` | 620 | | 620 |
| `certificates.c`, `ec.c`, `rsa.c`, `rom_crypto.c` | 4064 | 4052 | 4064 |
| records, Poly1305 | 2990 | 2990 | 2990 |
| **all** | **44535** | **40376** | **52922** |

- TLS 1.3 alone is 4.1 KB smaller than 1.2 today, next to it 8.2 KB more.
- With 1.3 alone BearSSL's handshake (6.9 KB), its engine and its records (3.7 KB) are gone.
- Of the 14.7 KB then left, 6.1 KB are its check of certificates and 3.8 KB SHA-384 with SHA-512. The rest are small ciphers.

### Certificates

The check is BearSSL's, in `firmware/tls/certificates.c` for both handshakes: the search for roots, the dates, the decision of the
program (`cyw_tls_on_verify()`), and whether an old session may be used. The hash that the program sees and the key that checks the
signature come from the same bytes. Our own would have to read DER, names, dates, the constraints of authorities and the usage of keys, and
check each signature. Most faults of TLS libraries were found there. It comes last, and only with the tests of BearSSL, those
here, and a comparison with OpenSSL on random damaged certificates.

## Memory

| | bytes |
|---|---:|
| in a handshake, once | 4192 ours (1900 for the ClientHello, 1024 for a message, 620 for the ticket), 3048 for BearSSL's check, 2240 for roots, and the stack of 4608, of which 3668 were used (emulator) |
| of each connection afterwards | 120 for the secrets and the message in work, and 2 x 56 for the keys as today |
| to go on with a session, each of 2 | 812, with a ticket of up to 512. Longer ones are skipped |
| for a ticket that comes in pieces, once | 648 |

A certificate is never stored as a whole, as today, and neither is a request for one, which can have a long list of authorities. Other
messages may have 1024 bytes. Tickets come after the handshake, so they are read on the stack of the main loop: 2208 bytes of it with
SHA-384 (emulator). That has to fit when the records come.

## Decisions

**TLS 1.2 and 1.3 together only when both are ours.** One ClientHello offers both, and the server chooses. BearSSL cannot go on from a
ClientHello of ours. To try 1.3 first and connect again with 1.2 would be a fallback that an attacker can cause, so it is not done. Until
then a connection is for 1.2 or for 1.3, chosen by the program. So the next step after sessions is TLS 1.2 in this handshake: the same
ClientHello, curves and check, and another order of messages and another way to the keys.

**Downgrade.** A server that answers with 1.2 or less gets `protocol_version`. If its random number has the mark that it could have
done 1.3, somebody has changed our message: `illegal_parameter`. Once 1.2 is offered too, this mark is the protection and must be checked. `tls_client.c` does not look at it, so nothing may go back
from 1.3 to 1.2 by itself before that, by a second connection either.

**Small records: not in general.** With `record_size_limit` (RFC 8449) a record could fit into one packet: 1439 bytes, one block of the
pool, no reservation of 13 blocks, no wait for the tag of 16 KB. But none of eight public servers agreed (measured), nor does OpenSSL
4.1.1, and with it Mosquitto and most small servers. Records of up to 16 KB therefore stay, as with 1.2. The handshake can ask
(`record_max`), which is off. OpenSSL knows the older `max_fragment_length` with 512 to 4096 bytes; if our own servers shall send
small records, that is the one to add. QUIC solves it: each packet is opened alone.

**Middlebox compatibility: on** with TLS: a random session ID and one ChangeCipherSpec before our second message. It costs 38 bytes.
Off with QUIC and DTLS.

**The sizes that we send:** if a server names a limit, it is in `hs.record_max`. Our records have at most 1 KB, so only limits below matter.

**Sessions: PSK with a new key exchange (`psk_dhe_ke`) only.** It costs two steps of X25519, and who steals a ticket later cannot read old
connections. The saving is the certificate and its signature, two thirds of the time with P-256. Rules as with 1.2: for the same server, port
and roots, 24 hours and the end of the first certificate at most, kept with the hash of the key for the program's decision. New:
each ticket is used once, so nobody can follow a device by it, and the server sends new ones in each connection. A ticket comes after the
handshake, so a connection has to keep a secret of 32 or 48 bytes until then.

**0-RTT: no.** Its data can be sent again by anybody who has recorded it, and the server may act on it twice: switch a light, or publish
a message. It has no new key either, so a stolen ticket opens it. Each program would have to know which of its requests are harmless.
The gain is one round trip, 20 to 100 ms, next to 90 ms for X25519.

**New keys: answered, never asked for.** AES-GCM should have new ones after 2^24.5 records, 24 GB in our records of 1 KB. The answer needs
room in the send queue for one message of 5 bytes, at any time; the carrier has to keep it until there is some. A server can ask without
end, and each time costs a calculation and an answer, so the carrier needs a limit too.

**No hybrid key exchange after quantum computers** (X25519MLKEM768) yet: 1.2 KB more in the ClientHello, which then needs two packets, and
some KB of code. All servers still take X25519. To be looked at again each year.

## Server

`server.c` is the other role on the same parts: the same carrier, transcript, secrets, `later_t` and curves, so records, DTLS and the
chip's sockets need nothing new for it. `serve_start()`, `serve_take()` until `done` or an alert. What it does:

| | |
|---|---|
| versions | TLS 1.3. A client that offers less gets `protocol_version` |
| ciphers, curves | those of the client, in our order: ChaCha20, AES-128-GCM, AES-256-GCM; X25519, P-256 |
| HelloRetryRequest | if the client knows one of our curves and has sent no key for it. Without a cookie: the state stays here |
| certificate | one chain for the board, up to 3 KB as a message, with a key for P-256. Signed with ECDSA and SHA-256 |
| sessions | one ticket after each handshake, for 24 hours, with a new key exchange. No data before the handshake (0-RTT) |
| new keys | answered, as the client does |
| request for a certificate of the client | missing: it needs the check on the Pico that is being built |
| TLS 1.2, RSA keys | missing. RSA needs a calculation with the secret number that takes the same time for every key, which `rsa.c` has not |

**One certificate for every name.** The name that a client asks for (SNI) is read for its form only. A board is reached by its address, by
a name of mDNS, or by what a router calls it, and cannot know all of them. Whether the certificate fits is the client's check, and
OpenSSL, curl and Python do refuse a wrong name (tested).

**Tickets without a list.** A ticket is the secret of its session with the suite and the time, closed with ChaCha20-Poly1305 (the code of
the records) and a key that the chip makes at its first handshake and keeps in RAM: 110 bytes for the client, nothing for the board. After
a restart old tickets do not open, and the handshake is a full one. A ticket can be used more than once; that is safe because each
connection has a new key exchange and nothing is sent before it. What a client could gain by repeating one is the time of our X25519,
as without a ticket. A ticket for a suite with another hash is not used.

**The key.** The secret number is given to `serve_start()` and used in one place, `key_sign_ecdsa()` (`firmware/tls/key.c`, micro-ecc,
whose time does not depend on it). It is never part of a message, and the tests print no key.

**Checked before use.** `serve_identity_fits()` says when the chain is loaded whether a handshake can show it, so a chain that is too
long fails there and not with each client.

### Time and memory of the server

Calculated from instructions in the emulator, as [above](#steps) (`tests/hs_chip.py`); a board has not run it yet.

| ms, calculated | X25519, a chain of two | after a retry with P-256, SHA-384 |
|---|---:|---:|
| ClientHello, to our Finished: two steps of the curve, and the signature | 148 | 2 + 191 |
| Finished of the client, and the ticket | 4 | 19 |
| **all** | **152** | **212** |
| longest stretch without a pause | 9 | 37 |
| **all, with an old session** | **103** | **169** |

The signature takes 50 ms of a full handshake, and a session saves exactly that. It pauses after each multiplication, and X25519
after each piece of 5 ms ([above](#steps)). The 37 ms are the secrets of an old session with SHA-384, which a client gets only if
it offers no other cipher.

| | bytes |
|---|---:|
| code, next to the client's | 5339: `server.c` 4489, signing 584 in micro-ecc and 266 around it |
| in a handshake, once | 3824: 3072 for the ClientHello and our Certificate, 456 for the two hashes of the messages. Stack: 2148 of 4608 used |
| always | 57 for the key of the tickets, and the chain and the key of the board |
| of each connection afterwards | as a client's: 144 for the secrets |

A ClientHello of OpenSSL 4.1 has 1.5 KB with its key for after quantum computers, a browser's 1.8 KB; longer ones than 3 KB are
refused with `internal_error`.

## Records of TLS 1.3

`tls_record.c` has three forms of a record: plain, as a handshake begins, TLS 1.2 and TLS 1.3. One reader and one writer do all of them,
on `aead.h`, which DTLS shares. What 1.3 changes: no number before the text (8 bytes less with AES), the nonce is the IV with the
number of the record in it as with ChaCha20 in 1.2, the tag covers the 5 bytes of the header and not 13, and the type is the last byte
of the text that is not 0. So the end of the text is known only when the whole record is decrypted: the reader remembers where the last
byte was that is not 0, and says with `TLS_SURE` how much of the text counts. Nothing was given out before that anyway. A record of the
Pico has 5 bytes before its text and 17 after it; the chip tells both numbers in `head_bytes`.

The reader also gives the messages of a handshake to its caller from where they are, so a Certificate of 16 KB needs no memory besides
the packets it came in. A ChangeCipherSpec that is not encrypted is taken while a handshake of 1.3 goes on, and only then.

## In the chip

`firmware/sockets/tls_tight.c` is the carrier, `tls_work.c` has the stack of the handshake and the questions to the Pico, for this
handshake and for BearSSL's.

- **Received:** a record stays in its packets until its tag was right, as the text for the Pico does. Then its content goes to
  `hs_take()` on the other stack, piece by piece from the packets, and the packets are given back. No record is read further while
  one waits to be used, because a message can change the keys for the next record.
- **Sent:** `send()` runs on the stack of the handshake. Plain messages (the ClientHello, up to 1.9 KB) are copied into the send
  queue of TCP under a header of 5 bytes; encrypted ones (Finished, 36 or 52 bytes) are sealed in 147 bytes of that stack. Without
  room in the queue the stack waits there, and the main loop goes on.
- **After the handshake** tickets and KeyUpdate are read on the stack of the main loop by `later_take()`. That is done only while the
  place for a short record that TCP keeps for each connection (`tip_insert()`, 32 bytes) is free, because the answer to a KeyUpdate
  goes there. So a server that asks for new keys without end gets one answer for each of ours that was acknowledged, and no memory.
- **Errors:** `health.tls_error` has the alert that fits, as in RFC 8446, or 256 and the alert of the server. We send our alert if
  there is room at once; the connection is over in any case.
- **Versions:** a connection is for 1.3 or for 1.2, by `tls_least()`. A server that only has the other one fails with `EPROTO`.
- **Limits:** without `CYW_NET_BARE` a record may have 4096 bytes of text, also one with a certificate. OpenSSL sends each message
  of its handshake in a record of its own, so chains up to that size work.

## Tests

`tests/hs_native.py` (ASan and UBSan, `tests/hs_client.py` has the records, `tests/hs_server.py` a server that breaks rules on purpose):

| | |
|---|---|
| RFC 8448, sections 3, 5 and 7 | all secrets and both Finished |
| OpenSSL | 5 kinds of keys, 3 ciphers x 2 curves x 3 PSS hashes, chains, padding, cookies, small records, a request for a certificate, cut into single bytes |
| certificates | all bad ones of `tests/tls.py`, the decision of the program, a key that may not sign, a wrong order, and a chain with each byte changed |
| rules | each check of the handshake with a transcript that is right all the same, with the alert it has to cause |
| sessions | each limit of time, one use for each ticket, other servers, a server that does not take it or does not know the secret, damaged tickets |
| damaged messages | each byte changed, cut at each place, longer, left out, twice, exchanged, and 20000 random changes |

`tests/wycheproof.py`: the vectors for X25519, P-256, ECDSA with P-256 and P-384, RSA-PSS, PKCS#1 and HMAC with the three hashes.
All as they should be. Signatures that are not DER to the letter, and PKCS#1 without the NULL after the name of the hash, are
refused. Not for HKDF, which the examples of RFC 8448 cover.

`tests/hs_fuzz.py`: libFuzzer with lists of messages that start from good handshakes. It leaves out, repeats and changes messages and keeps
their lengths right. To get past the signature of the server, which no fuzzer can make, it takes each one as good in most runs; in the
others there is no root, and nobody may get to the end. Besides the sanitizers it checks that only a right Finished ends a handshake,
after a chain and a signature or with an old session, and that nothing is read after the end of a message. It does not see a read
too far inside of the memory of BearSSL or `certificates.c`. Curves are not watched.

`tests/hs_serve_native.py`, for the server (`tests/hs_serve.py` has a listening socket with records and a client that breaks rules on purpose):

| | |
|---|---|
| OpenSSL 4.1 `s_client` | 3 ciphers x 6 offers of curves (with a retry, and with the key for after quantum computers that we skip), a name, another name, none; a certificate signed by itself; sessions, also after a retry; TLS 1.2 only, no curve or signature in common |
| curl (LibreSSL), Python `ssl` | a page over `https://`, sessions, and that they refuse another name |
| our own client | `hs.c` with `server.c` over records, with a session, cut into single bytes |
| rules | each check of the ClientHello with the alert it has to cause; bad keys; a wrong, short, long or misplaced Finished; messages of the wrong level; a ClientHello that is too long; all of a recorded client sent again; a client that stops after or inside of each message |
| sessions | each limit of time, a ticket of another board or changed in any byte, another hash, a wrong MAC, malformed offers, after a retry |
| damaged ClientHello | each byte changed in two ways, cut at each place, longer, and 3000 random changes: nothing is read outside, and the handshake ends only with a Finished that fits |

`tests/hs_serve_fuzz.py`: libFuzzer as for the client, from good handshakes with a session each. Only a right Finished, which the
fuzzer cannot make, may end a handshake or give out keys for data. 0.9 million inputs in 120 s without a finding.

`tests/identity_native.py`: how the Pico reads the board's certificates and key from PEM or DER (`pico/tls/tls_identity.c`).

Not done: other peers than OpenSSL and LibreSSL (GnuTLS, NSS, a browser).

## What remains

1. TLS 1.2 in this handshake. Then BearSSL's handshake can go, and one ClientHello offers both versions.
2. Our own check of certificates.
3. The server in the chip: a listening socket with TLS, the board's certificate from the program, how many at once, and its time on a board.
