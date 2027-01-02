// SPDX-License-Identifier: MIT
// The air between virtual boards (this folder) and their access point: Unix datagram sockets, one message in each datagram.
//
// The air has a socket with a known path. Every board binds one of its own to another path, as what is for it goes to
// the address its messages came from. A path has at most 103 bytes on a Mac. Everybody sets SO_RCVBUF and SO_SNDBUF to
// AIR_BUFFER, as the defaults of a Mac hold only two frames. ENOBUFS is never a loss on the air: try again, or stop with an error.
//
//   AIR_TUNE    board -> air. At its start and with every other channel. From then on the board gets the frames on `channel`,
//               and only those. The same path again means that the board has started again or looks for another channel.
//               Channel 0: it is going away. If a path refuses a message (ECONNREFUSED, ENOENT), its board has gone.
//   AIR_FRAME   both ways. data: the 802.11 frame as on air, from the frame control on, without the checksum (FCS) and without what
//               comes before it on air. Encrypted ones are really encrypted, with CCMP header and proof.
//               Every try is a message with a `number` of its own, and repeats have the retry bit in the frame.
//   AIR_ANSWER  both ways, for every AIR_FRAME whose first address is not a group (data[4] & 1 is 0) and that is no CTS, and only for those.
//               `number` is that of the frame. acknowledged: 1 = the acknowledgement was heard, 0 = it was not.
//
// It stands for the acknowledgement and for the silence without one, so nobody guesses from the time that something was lost,
// however busy the PC is. Who sends such a frame waits for its answer before the next one to the same receiver, and repeats
// it after a 0. A receiver without memory for a frame answers 0. Acknowledgements are never sent as frames, an RTS only as
// a test, and the CTS of a board comes as a frame.
//
// Loss is made by the air, so there is one place with one seed for it:
//   to a board: the frame is not sent, or the board's answer 1 is taken as 0;
//   from a board: the frame is dropped and answered 0, or taken and answered 0. The board repeats it then, with the retry bit.
//
// The air answers every frame of a board, for the access point or for whoever else has the address; 0 if nobody has it. It may
// pass the frames of a board on to others on the same channel. A board ignores those that are not for it, without an answer.
//
// Everything is little endian, without gaps. A message has AIR_HEAD + `bytes` bytes.
#pragma once
#include <stddef.h>
#include <stdint.h>

enum { AIR_MAGIC = 0x31524941 };  // "AIR1". Another format gets another number
enum { AIR_TUNE = 1, AIR_FRAME = 2, AIR_ANSWER = 3 };
enum { AIR_CUT_OFF = 1, AIR_DAMAGED = 2, AIR_NO_DMA = 3, AIR_SHIFTED = 4, AIR_HEADLESS = 5, AIR_SHRINKS = 6 };
// The signal ends somewhere in it; a bit is wrong; the DMA does not bring it, or brings it shifted; the MAC never says that the PLCP header is
// there; at the end it counts fewer bytes than before
enum { AIR_MOST = 1552, AIR_BUFFER = 1024 * 1024 };

typedef struct {
    uint32_t magic;
    uint8_t kind;          // AIR_...
    uint8_t channel;       // 1 to 13
    int8_t dbm;            // strength at the receiver. From a board: its power
    uint8_t mbit;          // AIR_FRAME: rate in Mb/s, for who wants to count time on air. Nobody has to wait for it
    uint64_t us;           // when it was sent: CLOCK_MONOTONIC, the same for all processes. For logs, and for the order
    uint32_t number;       // AIR_FRAME: of the sender, counts up. AIR_ANSWER: that of the frame
    uint16_t bytes;        // AIR_FRAME: of data, else 0
    uint8_t acknowledged;  // AIR_ANSWER
    uint8_t fault;         // AIR_FRAME to a board: what goes wrong in its receiver, AIR_CUT_OFF ... Else 0
    uint8_t address[6];    // of the sender
    uint8_t data[AIR_MOST];
} air_t;

enum { AIR_HEAD = offsetof(air_t, data) };
_Static_assert(AIR_HEAD == 30 && offsetof(air_t, us) == 8 && offsetof(air_t, number) == 16, "the format");
