// SPDX-License-Identifier: MIT
// The characteristics of the Pico: the chip keeps the values and answers every read. What the other
// side writes goes to the Pico through the receive ring of the characteristic; values from the Pico
// come through the send ring.
#include "parts.h"
#include "gatt.h"

typedef struct {
    int index;  // in gatt.c
    uint32_t bytes;
    uint8_t *value;
} value_t;

static value_t values[CYW_BT_CHARACTERISTICS];
static uint32_t count, used;
static uint8_t room[CYW_BT_GATT_BYTES] __attribute__((aligned(4)));

static int slot_of(const value_t *v) {
    return BT_GATT_SLOT + (v - values);
}

static void set_value(value_t *v, const void *data, uint32_t bytes) {
    memcpy(v->value, data, bytes);
    v->bytes = bytes;
}

static int on_read(void *arg, uint8_t *to, uint32_t size) {
    const value_t *v = arg;
    memcpy(to, v->value, v->bytes);
    return v->bytes;
}

static int on_write(void *arg, const uint8_t *data, uint32_t bytes) {
    value_t *v = arg;
    if (!bt_rx_message(slot_of(v), data, bytes))
        return ATT_ERROR_INSUFFICIENT_RESOURCES;
    set_value(v, data, bytes);
    return 0;
}

static void *reserve(uint32_t bytes) {
    bytes = (bytes + 3) & ~3u;
    if (bytes > sizeof room - used)
        return NULL;
    used += bytes;
    return room + used - bytes;
}

static bool reserve_ring(bt_ring_t *ring, uint32_t queue, uint32_t size) {
    uint32_t bytes = 16;
    while (bytes < btstack_max(queue, bt_message_bytes(size)))
        bytes *= 2;
    *ring = (bt_ring_t){(uint32_t)reserve(bytes), bytes};
    return ring->at;
}

static bool uuid_bytes_valid(uint32_t n) {
    return n == 2 || n == 16;
}

// Returns the slot
CYW_CALL(int, bt_gatt_add, const bt_characteristic_t *c) {
    static const bt_gatt_user_t user = {.read = on_read, .write = on_write};
    bt_finish();
    if (count == CYW_BT_CHARACTERISTICS || c->size > BT_GATT_LONGEST || !uuid_bytes_valid(c->service_bytes) ||
        !uuid_bytes_valid(c->uuid_bytes))
        return -EINVAL;
    bt_ring_t rx = {0}, tx;
    bool writable = c->flags & (CYW_GATT_WRITE | CYW_GATT_WRITE_NO_RESPONSE);
    uint32_t was = used, queue = c->flags & (CYW_GATT_NOTIFY | CYW_GATT_INDICATE) ? c->queue : 0;
    value_t *v = &values[count];
    v->value = reserve(c->size);
    bool fits = v->value && reserve_ring(&tx, queue, c->size) && (!writable || reserve_ring(&rx, c->queue, c->size));
    v->index = fits ? bt_gatt_add_to(c, &user, v) : -ENOMEM;
    if (v->index < 0) {
        used = was;
        return v->index;
    }
    count++;
    bt_take_slot(slot_of(v), BT_CONNECTED, rx, tx);
    bt_status[slot_of(v)].longest = c->size;
    return slot_of(v);
}

// A value that cannot be sent now stays in the ring
void bt_gatt_step(void) {
    static uint8_t data[BT_GATT_LONGEST];
    uint32_t bytes;
    for (value_t *v = values; v < values + count; v++)
        while (bt_tx_message(slot_of(v), data, &bytes) && bt_gatt_send(v->index, data, bytes) != -EAGAIN) {
            set_value(v, data, bytes);
            bt_tx_done(slot_of(v), bt_message_bytes(bytes));
        }
}
