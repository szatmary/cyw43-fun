# TLS 1.3 with a handshake of our own

A study and a prototype, on a PC only. Nothing here is in a program for the chip yet: the connections of today are TLS 1.2 on
BearSSL, see [protocols.md](protocols.md#tls). "Measured" means on this PC, "board" on a Pico W, "emulator" that instructions were
counted and the time calculated from them.

What is ours: the protocol, its states and its parsers. Ciphers, hashes and curves are published implementations. Certificates are
always checked up to a root, and an error always ends the connection.

## State

| | |
|---|---|
| X25519 and P-256, AES-128-GCM, AES-256-GCM, ChaCha20 | works with OpenSSL 4.1.1 and with eight public servers, one connection each |
| certificates with P-256, P-384 and RSA 2048 to 4096, ECDSA and RSA-PSS in the handshake | works. Certificates signed with PSS: no, we do not offer it |
| HelloRetryRequest with another curve, a cookie, or both | works |
| request for a certificate of ours | answered with "none" |
| new keys (KeyUpdate), both directions | tested with a server of our own, not yet with OpenSSL |
| sessions (PSK with a new key exchange) | work with OpenSSL, also after a HelloRetryRequest |
| records of TLS 1.3 on the chip | missing. In the tests Python makes them |
| the program decides about a certificate (`tls_decide_t`) | missing until `chip-sockets-tls-stream` is merged, see [below](#certificates) |
| own check of certificates | missing |

## Parts

`firmware/tls/hs`:

| | |
|---|---|
| `hs.c` | the states and the messages until Finished |
| `later.c` | what a connection keeps, and the messages after the handshake |
| `session.c` | the tickets of the last two servers |
| `schedule.c` | transcript, HKDF, all secrets |
| `curve.c` | key exchange, a thin layer on micro-ecc |
| `chain.c` | certificates and the signature of the server. The only file that knows BearSSL's X.509 |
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

There are no steps in the state machine. As today it runs on the stack of `tls_work.c`, and long calculations call `tls_pause()`.
What a step would have to keep is inside of micro-ecc and BearSSL, which can only be cut in this way.

Instructions in the emulator. The time assumes 3.07 cycles for each, so that the check of a P-256 signature takes the 63 ms that a board
needed; SHA-256 of the ROM is added with its 68 cycles per byte. The longest stretch is the one without `tls_pause()`.

| ms, calculated | X25519, chain with P-256 | retry with P-256, chain with P-384, SHA-384 | X25519, chain with RSA-4096 and 2048 |
|---|---:|---:|---:|
| ClientHello, makes a key | 28 | 28 | 28 |
| HelloRetryRequest, makes another | | 39 | |
| ServerHello, shared secret | 33 | 53 | 33 |
| Certificate | 71 | 331 | 212 |
| CertificateVerify | 65 | 62 | 38 |
| Finished | 4 | 20 | 4 |
| **all** | **201** | **533** | **316** |
| longest stretch | 65 | 64 | 33 |

- **Longer than a few ms in one piece:** all of X25519 and P-256. Only P-384 and RSA have pauses inside. This is so today as well.
  `crypto_slices.h` has X25519 in slices of 2 ms, but it is a second X25519 next to that of micro-ecc. For P-256 micro-ecc needs
  a place for a pause in its loops, which its fast code for that curve does not offer. With our own firmware the radio goes on
  meanwhile; what waits is TCP and the other sockets.
- The second key after a HelloRetryRequest is the price for sending only X25519 at first. A share for P-256 in each ClientHello would
  cost that time in every connection, and all eight public servers took X25519.

## Building blocks

| | |
|---|---|
| there | SHA-256 (ROM), SHA-384 and SHA-512 (BearSSL), HMAC, ECDSA and key exchange (micro-ecc), RSA (`rsa.h`), ChaCha20, AES-GCM |
| RSA-PSS | the unpacking is in BearSSL (`br_rsa_pss_sig_unpad()`, 0.5 KB), on top of our RSA |
| HKDF, transcript | written, on BearSSL's HMAC. Both hashes run until the server has chosen one, so ClientHello need not be kept |
| certificates without BearSSL | missing, see [below](#certificates) |

### What stays of BearSSL

Code and constants in bytes, compiled as for the chip and linked without the rest of the program (`tests/hs_chip.py`):

| | TLS 1.2 today | 1.3 alone | both |
|---|---:|---:|---:|
| BearSSL | 26085 | 14737 | 26651 |
| micro-ecc | 11940 | 12068 | 12068 |
| our handshake | | 7261 | 7261 |
| `tls_client.c`, `rom_crypto.c` | 4076 | 3544 | 4076 |
| records, Poly1305 | 2930 | 2930 | 2930 |
| **all** | **45031** | **40540** | **52986** |

- TLS 1.3 alone is 4.5 KB smaller than 1.2 today, next to it 8 KB more. 0.75 KB of our handshake is a second copy of `rsa.h`, which goes
  when both use one file.
- With 1.3 alone BearSSL's handshake (6.9 KB), its engine and its records (3.7 KB) are gone.
- Of the 14.7 KB then left, 6.1 KB are its check of certificates and 3.8 KB SHA-384 with SHA-512. The rest are small ciphers.

### Certificates

The check is BearSSL's, through `tls_client_check()` with its search for roots. For that the prototype needs a client of BearSSL that it
does not use (3.4 KB RAM). Our own would have to read DER, names, dates, the constraints of authorities and the usage of keys, and
check each signature. Most faults of TLS libraries were found there. It comes last, and only with the tests of BearSSL, those
here, and a comparison with OpenSSL on random damaged certificates.

The decision of the program (`cyw_tls_on_verify()`) belongs to `chain_end()`. Its rule stays: the hash that the program sees and the
key that checks the signature must come from the same bytes. In `chip-sockets-tls-stream` that logic is inside of `tls_client.c` and
bound to BearSSL's engine. Before both handshakes can use it, it has to move into a file of its own, which `chain.c` then is.

## Memory

| | bytes |
|---|---:|
| in a handshake, once | 1664 ours, 3048 for BearSSL's check, 2240 for roots, and the stack of 4608, of which 3668 were used (emulator) |
| of each connection afterwards | 120 for the secrets and the message in work, and 2 x 56 for the keys as today |
| to go on with a session, each | about 48 and a ticket, usually 200 to 300 bytes (not measured), up to 64 KB allowed. Longer ones than we keep are skipped |

A certificate is never stored as a whole, as today, and neither is a request for one, which can have a long list of authorities. Other
messages may have 1024 bytes.

## Decisions

**TLS 1.2 and 1.3 together only when both are ours.** One ClientHello offers both, and the server chooses. BearSSL cannot go on from a
ClientHello of ours. To try 1.3 first and connect again with 1.2 would be a fallback that an attacker can cause, so it is not done. Until
then a connection is for 1.2 or for 1.3, chosen by the program. So the next step after sessions is TLS 1.2 in this handshake: the same
ClientHello, curves and check, and another order of messages and another way to the keys.

**Downgrade.** A server that answers with 1.2 or less gets `protocol_version`. If its random number has the mark that it could have
done 1.3, somebody has changed our message: `illegal_parameter`. Once 1.2 is offered too, this mark is the protection and must be checked.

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
The gain is one round trip, 20 to 100 ms, next to 60 ms for X25519.

**New keys: answered, never asked for.** AES-GCM should have new ones after 2^24.5 records, 24 GB in our records of 1 KB. The answer needs
room in the send queue for one message of 5 bytes, at any time; the carrier has to keep it until there is some.

**No hybrid key exchange after quantum computers** (X25519MLKEM768) yet: 1.2 KB more in the ClientHello, which then needs two packets, and
some KB of code. All servers still take X25519. To be looked at again each year.

## Records of TLS 1.3

`tls_record.c` is for 1.2. What changes: no number before the text (8 bytes less with AES), the nonce is the IV with the number of the record
in it as today with ChaCha20, the tag covers the 5 bytes of the header and not 13, and the type is the last byte of the text that is not 0.
So the end of the text is known only when the whole record is decrypted; the text that goes to the Pico must be cut after the tag
was checked, which is when it is given out today. A record of 1024 bytes as the Pico writes it has one byte less for text, and no
longer 8 bytes of a number.

## Tests

`tests/hs_native.py` (ASan and UBSan, `tests/hs_client.py` has the records, `tests/hs_server.py` a server that breaks rules on purpose):

| | |
|---|---|
| RFC 8448, sections 3, 5 and 7 | all secrets and both Finished |
| OpenSSL | 5 kinds of keys, 3 ciphers x 2 curves x 3 PSS hashes, chains, padding, cookies, small records, a request for a certificate, cut into single bytes |
| certificates | all bad ones of `tests/tls.py`, a key that may not sign, a wrong order, and a chain with each byte changed |
| rules | each check of the handshake with a transcript that is right all the same, with the alert it has to cause |
| sessions | each limit of time, one use for each ticket, other servers, a server that does not take it or does not know the secret, damaged tickets |
| damaged messages | each byte changed, cut at each place, longer, left out, twice, exchanged, and 20000 random changes |

Not done: Wycheproof vectors for ECDSA, RSA-PSS and X25519, a fuzzer that follows the coverage, other peers than OpenSSL (GnuTLS, NSS).

## What remains

1. The branch with the certificate callback merged, and the check in one file for both handshakes.
2. The vectors and the fuzzer.
3. Records for 1.3, then a first connection on a board.
4. TLS 1.2 in this handshake. Then BearSSL's handshake can go.
5. Our own check of certificates.
