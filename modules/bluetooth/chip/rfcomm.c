// SPDX-License-Identifier: MIT
// Serial ports over classic Bluetooth: sockets of the Pico on RFCOMM channels. The other side may send
// only as many packets as the receive ring has room for.
#include "parts.h"
#include "classic/rfcomm.h"
#include "classic/sdp_server.h"
#include "classic/sdp_util.h"
#include "classic/spp_server.h"

_Static_assert(!(CYW_BT_SOCKET_BYTES & (CYW_BT_SOCKET_BYTES - 1)), "the rings need a power of two");

enum { FRAME = CYW_BT_SOCKET_BYTES < 1024 ? CYW_BT_SOCKET_BYTES / 2 : 512, CHANNELS = 30 };

static struct {
    uint16_t id;       // of BTstack, 0 = it has let the connection go
    uint16_t frame;    // longest packet
    uint32_t granted;  // packets that the other side may still send
    uint32_t record;   // of a listening socket: its entry in the service list
} sockets[1 + CYW_BT_SOCKETS];

static uint8_t rings[CYW_BT_SOCKETS][2][CYW_BT_SOCKET_BYTES] __attribute__((aligned(4)));
static uint8_t records[CYW_BT_SOCKETS][128] __attribute__((aligned(4)));

static int find(uint16_t id) {
    for (int i = 1; i <= CYW_BT_SOCKETS; i++)
        if (bt_status[i].state != BT_FREE && sockets[i].id == id)
            return i;
    return -1;
}

static int listener(uint8_t channel) {
    for (int i = 1; i <= CYW_BT_SOCKETS; i++)
        if (bt_status[i].state == BT_LISTENS && bt_status[i].channel == channel)
            return i;
    return -1;
}

static int take_free(uint32_t state) {
    for (int i = 1; i <= CYW_BT_SOCKETS; i++) {
        if (bt_status[i].state != BT_FREE)
            continue;
        memset(&sockets[i], 0, sizeof sockets[i]);
        bt_take_slot(i, state, (bt_ring_t){(uint32_t)rings[i - 1][0], CYW_BT_SOCKET_BYTES},
                     (bt_ring_t){(uint32_t)rings[i - 1][1], CYW_BT_SOCKET_BYTES});
        return i;
    }
    return -ENFILE;
}

static void release(int i) {
    sockets[i].id = 0;
    bt_status[i].parent = 0;
    bt_status[i].state = BT_FREE;
}

static void on_incoming(uint8_t *p) {
    uint16_t id = rfcomm_event_incoming_connection_get_rfcomm_cid(p);
    uint8_t channel = rfcomm_event_incoming_connection_get_server_channel(p);
    int from = listener(channel), i = from < 0 ? -1 : take_free(BT_OPENING);
    if (i < 0) {
        rfcomm_decline_connection(id);
        return;
    }
    sockets[i].id = id;
    sockets[i].granted = 1;
    bt_status[i].channel = channel;
    bt_status[i].parent = from;
    rfcomm_event_incoming_connection_get_bd_addr(p, bt_status[i].address);
    rfcomm_accept_connection(id);
}

static void on_rfcomm(uint8_t type, uint16_t id, uint8_t *p, uint16_t bytes) {
    int i;
    if (type == RFCOMM_DATA_PACKET) {
        i = find(id);
        if (i < 0)
            return;
        sockets[i].granted--;
        if (bt_status[i].state == BT_CONNECTED)
            bt_rx_put(i, p, bytes);  // granted only with room
        return;
    }
    if (type != HCI_EVENT_PACKET)
        return;
    switch (hci_event_packet_get_type(p)) {
    case RFCOMM_EVENT_INCOMING_CONNECTION:
        on_incoming(p);
        return;
    case RFCOMM_EVENT_CHANNEL_OPENED:
        i = find(rfcomm_event_channel_opened_get_rfcomm_cid(p));
        if (i < 0)
            return;
        if (rfcomm_event_channel_opened_get_status(p))
            release(i);
        else {
            sockets[i].frame = rfcomm_event_channel_opened_get_max_frame_size(p);
            bt_status[i].state = BT_CONNECTED;
        }
        return;
    case RFCOMM_EVENT_CHANNEL_CLOSED:
        i = find(rfcomm_event_channel_closed_get_rfcomm_cid(p));
        if (i < 0)
            return;
        sockets[i].id = 0;
        if (bt_status[i].state == BT_CONNECTED) {
            bt_publish();
            bt_status[i].state = BT_ENDED;
        } else
            release(i);
        return;
    }
}

void bt_rfcomm_begin(void) {
    rfcomm_init();
    sdp_init();
}

static void send_some(int i) {
    bt_ring_t r = bt_status[i].tx;
    uint32_t left;
    while ((left = bt_tx_in(i) - bt_status[i].tx_out) && rfcomm_can_send_packet_now(sockets[i].id)) {
        uint32_t at = bt_status[i].tx_out % r.size, n = btstack_min(btstack_min(left, r.size - at), sockets[i].frame);
        if (rfcomm_send(sockets[i].id, (uint8_t *)r.at + at, n))
            return;
        bt_tx_done(i, n);
    }
}

void bt_rfcomm_step(void) {
    for (int i = 1; i <= CYW_BT_SOCKETS; i++) {
        uint32_t state = bt_status[i].state;
        if (!sockets[i].id || (state != BT_CONNECTED && state != BT_CLOSING))
            continue;
        send_some(i);
        if (state == BT_CLOSING) {
            if (bt_tx_in(i) == bt_status[i].tx_out)
                rfcomm_disconnect(sockets[i].id);  // tells when it is done
            continue;
        }
        uint32_t packets = bt_rx_room(i) / sockets[i].frame;
        if (packets > sockets[i].granted) {
            rfcomm_grant_credits(sockets[i].id, packets - sockets[i].granted);
            sockets[i].granted = packets;
        }
    }
}

// ---- Calls of the Pico --------------------------------------------------------------------------

static bool valid(uint32_t i, uint32_t state) {
    return i >= 1 && i <= CYW_BT_SOCKETS && bt_status[i].state == state;
}

CYW_CALL(int, bt_open) {
    bt_finish();
    return take_free(BT_OPEN);
}

CYW_CALL(int, bt_listen, uint32_t i, uint32_t channel) {
    bt_finish();
    if (!valid(i, BT_OPEN) || channel > CHANNELS)
        return -EINVAL;
    for (uint32_t c = 1; !channel && c <= CHANNELS; c++)
        if (listener(c) < 0)
            channel = c;
    if (listener(channel) >= 0)
        return -EADDRINUSE;
    if (rfcomm_register_service_with_initial_credits(on_rfcomm, channel, FRAME, 1))
        return -ENOMEM;
    uint8_t *record = records[i - 1];
    sockets[i].record = sdp_create_service_record_handle();
    spp_create_sdp_record(record, sockets[i].record, channel, "Serial Port");
    btstack_assert(de_get_len(record) <= sizeof *records);
    if (sdp_register_service(record)) {
        rfcomm_unregister_service(channel);
        return -ENOMEM;
    }
    bt_status[i].channel = channel;
    bt_status[i].state = BT_LISTENS;
    return 0;
}

// accept(): the Pico has found socket i with a parent
CYW_CALL(int, bt_take, uint32_t i) {
    bt_finish();
    if (i < 1 || i > CYW_BT_SOCKETS || !bt_status[i].parent)
        return -EINVAL;
    bt_status[i].parent = 0;
    return 0;
}

static void end(int i) {
    bt_status[i].parent = 0;
    if (sockets[i].id)
        bt_status[i].state = BT_CLOSING;  // bt_rfcomm_step() goes on
    else
        release(i);
}

CYW_CALL(int, bt_close, uint32_t i) {
    bt_finish();
    if (i < 1 || i > CYW_BT_SOCKETS || bt_status[i].state == BT_FREE || bt_status[i].state == BT_CLOSING)
        return -EBADF;
    if (bt_status[i].state == BT_LISTENS) {
        rfcomm_unregister_service(bt_status[i].channel);
        sdp_unregister_service(sockets[i].record);
        for (int k = 1; k <= CYW_BT_SOCKETS; k++)
            if (bt_status[k].state != BT_FREE && bt_status[k].parent == i)
                end(k);
    }
    end(i);
    return 0;
}
