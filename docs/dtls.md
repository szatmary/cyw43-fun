# DTLS 1.3 with the handshake of our own

A client for DTLS 1.3 (RFC 9147) in `firmware/tls/dtls`, on top of the handshake of [tls13.md](tls13.md). It runs on a PC against
OpenSSL. It is in no program for the chip yet: the handshake it needs comes into the chip with TLS 1.3, and DTLS follows on top of
that. "Measured" means on this PC.

## Why 1.3 first

| | DTLS 1.3 | DTLS 1.2 |
|---|---|---|
| handshake | `firmware/tls/hs` as it is: other version numbers, an empty place for the old cookie, labels that begin with `dtls13`. 57 lines changed | a second handshake: other messages, other keys, the cookie in a message of its own, ChangeCipherSpec. BearSSL has no DTLS, so it would be ours, and the TLS 1.2 that is planned in `hs` would be its base |
| a peer to test with | OpenSSL 4.1.1 here has it (`s_server -dtls1_3`); 3.x has not | every OpenSSL |
| who speaks it today | OpenSSL 4, wolfSSL, and little else | CoAP devices, most servers: Californium, libcoap with OpenSSL 3 or Mbed TLS, tinydtls |
| round trips, with the cookie | 2, and 1 with it known | 3 |
| what an eavesdropper sees | not the certificate, not the numbers of the records | both |

So 1.3 was nearly free and is where the project goes, and 1.2 is what most peers of today need.

**Proposal: DTLS 1.2, after TLS 1.2 is in `hs`.** What it would add to this carrier, which stays: records with the epoch and the whole
number in the clear and a nonce in front of the text (as `tls_record.c` has for TLS 1.2), flights that are sent again as a whole in
place of ACKs, HelloVerifyRequest, and ChangeCipherSpec as a record. An estimate, not measured: 150 lines in the carrier and 1 KB of
code on the chip, next to what TLS 1.2 in `hs` costs anyway. For CoAP the suites with a pre-shared key and AES-CCM-8
(`TLS_PSK_WITH_AES_128_CCM_8`, RFC 7252) are what small servers expect; CCM is in the chip for Wi-Fi, a PSK needs no certificate and
no curve. Without those two a DTLS 1.2 of ours reaches servers, and few devices.

## State

| | |
|---|---|
| handshake with OpenSSL 4.1.1: X25519 and P-256, three suites, certificates with P-256, P-384, RSA 2048 and 4096 | works |
| cookie: HelloRetryRequest and a second ClientHello | works; OpenSSL asks for it in every handshake |
| long chains in many small datagrams | works, in order |
| sessions | work: the second connection has one round trip less and no certificate |
| new keys (KeyUpdate) of the server, with and without ours | works |
| lost, repeated, late and replayed datagrams | work, see [Tests](#tests) |
| connection IDs | missing, see [below](#connection-ids) |
| a certificate of our own | as TLS 1.3: answered with "none" |
| in the chip | missing. Compiled for its processor (`-Os`, Cortex-M3) the two files are 4.4 KB of code (`dtls.c` 3324 bytes, `dtls_record.c` 1072), and a connection is 920 bytes (`dtls_t`), 416 of them its four sets of keys. The handshake is the one of TLS (`hs_t`, 4320 bytes, there once) |

## Parts

| | |
|---|---|
| `dtls_record.c` | the records with keys: a header of 5 bytes, the hidden number, the window against replays |
| `dtls.c` | a connection: messages with number and offset, sending again, ACKs, epochs, alerts |
| `../aead.c` | AES-GCM and ChaCha20-Poly1305, shared with the records of TLS |
| `../hs` | the handshake, shared with TLS 1.3 |

`dtls.c` is a carrier of the handshake as [tls13.md](tls13.md#no-records-in-the-handshake) describes it: it gets whole messages and
traffic secrets, and gives messages cut in any way.

### No buffers

- **What comes** is opened in the datagram in which it came. Messages of the handshake go to `hs_take()` in their order, piece by
  piece, and are not kept. A piece that comes too early is dropped and left out of the ACK, which is sent at once; so the server
  sends it again, and only it. The price: after a loss in the middle the rest of the server's messages comes twice. A chain of
  certificates would need 2 to 5 KB to wait for the piece that is missing.
- **What goes** is written where the caller says (`room()`, `go()`), on the chip straight into the frame.
- **Our messages** have to stay until the server has them. The ClientHello, up to 1900 bytes, stays where the handshake made it;
  "no certificate" and Finished, 60 bytes, and the answer to a KeyUpdate, 5 bytes, are in 64 bytes of the connection.

### Sending again

| | |
|---|---|
| our ClientHello, and Finished | again after 1 s, then 2, 4 and 8. After 15 s without a step forward the connection is over (`HS_SILENT`) |
| confirmed by | the server's next message in the handshake, an ACK after it |
| the server repeats itself while ours are out | ours go once more, at most each quarter of the wait |
| ACK in the handshake | at once when a piece is missing or came twice; after 250 ms when a part came and then nothing; then each second |
| ACK after the handshake | 50 ms after the last piece, so that one ACK serves both tickets, which OpenSSL sends in four records (measured: one ACK of 88 bytes in place of four of 40) |

An ACK names up to 16 records. Records without keys are never named: the answer to a ClientHello is a message.

### Records

The header is always `001 0 1 1 ee`: no connection ID, 16 bits of the number, a length, two bits of the epoch. One byte of the number
and no length would save 3 bytes in a datagram with one record; then a gap of 128 lost records would end the connection.
Text of the program has 5 bytes before it and 17 after it (its type and the tag), so 1450 bytes fit a datagram.

**The nonce** is the IV with the number of the record mixed into its end, without the epoch: so OpenSSL does it, and each epoch has
an IV of its own. RFC 9147 can be read either way. A second implementation as a peer (wolfSSL) is not tried.

**Replays.** A window of 64 numbers for each set of keys. A record is only noted there when its tag was right.

**Epochs and keys.** A connection has four sets of keys of 104 bytes: for reading, for writing, and one more for each direction
while keys change. For writing: the keys of the handshake until the server has our Finished, while text already goes with the new
ones; later the next keys until the server has our KeyUpdate. For reading: the keys before a KeyUpdate of the server, which goes on
with them until it has our ACK. They go when the first record with the new ones came. Found with OpenSSL: without them its ACK for our
KeyUpdate could not be read, and ours was sent again and again.

**Several records with text in one datagram:** the program gets the first one, the others are counted (`dropped`). A datagram of
the program is one piece of memory, and OpenSSL sends one record in each.

### Without keys

Before the server's ServerHello nothing is protected. Then, and only then, a message or a fatal alert without keys counts, so that a
server that cannot speak with us does not let us wait 15 s. Who can send us packets in that moment can end the handshake, with an
alert or with a ServerHello that is wrong. Afterwards records without keys are skipped, and so is everything that does not open.

## Decisions

**Text as soon as our Finished is out.** RFC 9147 allows it, and it saves a round trip. If that Finished gets lost, text that
follows it is lost too: the server cannot take it yet. OpenSSL also drops text until it has our ACK for its tickets. A program that
uses datagrams has to say things again anyway.

**Datagrams of the handshake have at most 1200 bytes.** Ours are never cut into pieces by anybody, and 1200 get through where 1472
do not. Only a ClientHello with a ticket and a long name comes near; it then goes in two records.

**New keys: answered, never asked for,** as TLS 1.3. A second KeyUpdate of the server that asks for ours before it has confirmed our
first ends the connection.

**No 0-RTT,** as TLS 1.3.

### Connection IDs

With one (RFC 9146, and in 1.3 an extension and a bit in the header) the server knows a connection by a number in each record and
not by address and port. A device that sleeps gets a new port from its router after a minute or two without packets (NAT), or a new
address; without an ID the next record then looks like one of a stranger, and a new handshake is needed: 2 round trips and a
signature, or 1 and none with a session. Not built. What it costs:

| | |
|---|---|
| handshake | the extension `connection_id` in ClientHello and ServerHello: about 40 lines in `hs`. We offer an empty one, as nothing comes to us by a changed address of ours |
| records that we send | the server's ID after the first byte, and in the tag: 1 byte of length and up to 20 of ID for each connection, and so many bytes more in each datagram |
| records that come | nothing, with an empty ID of ours |
| a server that has it | OpenSSL has none for DTLS 1.3 here (`s_server` has no option), wolfSSL and Mbed TLS (1.2) have |
| not covered | RequestConnectionId and NewConnectionId, and the check of a new address that RFC 9147 asks of the server |

It is worth having once a board sleeps between messages. It should come with a server to test it against.

## Not done

- In the chip, and on a board.
- Messages kept when they come out of order (above).
- A limit for records with one key (2^24.5 for AES-GCM with full tags): a connection would have to send 24 GB first.
- Other peers than OpenSSL. The nonce of a record (its number without the epoch) is therefore checked against one program only.
- DTLS 1.2, connection IDs, a certificate of our own, a server.

## Tests

`tests/dtls_native.py`: the client as a process with a real UDP socket (`tests/dtls_native.c`, with ASan and UBSan) against
`openssl s_server -dtls1_3`, through a relay in Python that sees every datagram.

| | |
|---|---|
| OpenSSL | 4 kinds of keys, 3 suites x 2 curves, a chain of RSA 4096 in datagrams of 300 bytes, sessions three times in a row, goodbye, new keys with `k` and `K` |
| nothing too many | a handshake has two ClientHello, one Finished and one ACK of ours, and nothing is sent again in 1.5 s |
| refused | a wrong name, an unknown root, an old certificate, the decision of the program, a server with DTLS 1.2 only, nobody there (15 s) |
| each datagram of a handshake | lost, twice, and late by 50 ms, one at a time, in both directions |
| all datagrams | three times each, the last one 0.3 s late: no text comes twice |
| replay | all datagrams of the server once more after the handshake: nothing comes of it |
| changed | one bit in a copy of each datagram of the server, before the right one |
| noise | empty, short and random datagrams, records without keys of each type, in every step |
| a wrong cookie | the handshake fails |

A handshake on this PC, measured, in bytes of UDP: 2260 in 14 datagrams with a certificate with P-256 (ours: 189, 299, 66 and the ACK
of 88), 1871 in 10 with a session. OpenSSL cuts what it sends into datagrams of 228 bytes unless it is told otherwise.

`tests/dtls_fuzz.py`: libFuzzer as the server and the network (`tests/dtls_fuzz.c`). No fuzzer can make the tag of a record, so its
input is a list of steps, and the harness seals what a step asks for with the keys the client reads with: a message of the
handshake (with the number the client waits for, whole or in pieces of 7 bytes), a record of any type with any text and a number
that is new, old or far ahead, with the keys of now or those before, a right Finished, a right ACK, a datagram as it is, text of
the program, and the clock going on. It starts from three good handshakes with a cookie, a request for a certificate, a ticket, new
keys, and a second handshake with the session; the server for them is that of `tests/hs_native.py`, which speaks DTLS with one
argument. The signature of the server is dealt with as in `tests/hs_fuzz.py`, and what the two share is `tests/hs_lax.h`.

Besides the sanitizers it checks that the program gets the text of a record exactly once, and only after the handshake and with
the keys of the application; that nothing else becomes text; that only a right Finished after a chain and a signature, or an old
session, ends a handshake; that no step makes the client send more than 6 datagrams; and that nobody reads the memory of the
handshake after its end, which the sanitizer then guards.
