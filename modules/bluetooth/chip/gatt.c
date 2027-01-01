// SPDX-License-Identifier: MIT
// The GATT server: the chip keeps the values and answers every read. What the other side writes goes
// to the Pico through the receive ring of the characteristic; values from the Pico come through the
// send ring and go to the other side if it has subscribed.
#include "parts.h"
#include "ble/att_db_util.h"
#include "ble/att_server.h"

enum { LONGEST = 512 };  // of any attribute

static struct {
    uint16_t handle;  // of the value; the configuration of the client follows it
    uint16_t flags, size, bytes, subscribed;
    uint8_t *value;
} list[CYW_BT_CHARACTERISTICS];

static uint32_t count, used;
static uint8_t room[CYW_BT_GATT_BYTES] __attribute__((aligned(4)));
static hci_con_handle_t client = HCI_CON_HANDLE_INVALID;
static bt_characteristic_t first;  // its service is advertised
static struct {  // a long value comes in parts
    int index;   // -1 = none
    uint16_t bytes;
    uint8_t data[LONGEST];
} parts = {.index = -1};

static int find(uint16_t handle, bool configuration) {
    for (uint32_t i = 0; i < count; i++)
        if (list[i].handle + configuration == handle &&
            (!configuration || list[i].flags & (CYW_GATT_NOTIFY | CYW_GATT_INDICATE)))
            return i;
    return -1;
}

static uint16_t on_read(hci_con_handle_t link, uint16_t handle, uint16_t offset, uint8_t *to, uint16_t size) {
    int i = find(handle, false);
    if (i >= 0)
        return att_read_callback_handle_blob(list[i].value, list[i].bytes, offset, to, size);
    i = find(handle, true);
    return i < 0 ? 0 : att_read_callback_handle_little_endian_16(list[i].subscribed, offset, to, size);
}

static void set_value(int i, const void *data, uint32_t bytes) {
    memcpy(list[i].value, data, bytes);
    list[i].bytes = bytes;
}

static int deliver(int i, const uint8_t *data, uint32_t bytes) {
    if (bytes > list[i].size)
        return ATT_ERROR_INVALID_ATTRIBUTE_VALUE_LENGTH;
    if (!bt_rx_message(BT_GATT_SLOT + i, data, bytes))
        return ATT_ERROR_INSUFFICIENT_RESOURCES;
    set_value(i, data, bytes);
    return 0;
}

static int on_part(int i, uint16_t offset, const uint8_t *data, uint16_t bytes) {
    if (i < 0)
        return ATT_ERROR_ATTRIBUTE_NOT_LONG;
    if (parts.index >= 0 && parts.index != i)
        return ATT_ERROR_PREPARE_QUEUE_FULL;
    if (parts.index < 0)
        parts.bytes = 0;
    if (offset != parts.bytes)
        return ATT_ERROR_INVALID_OFFSET;
    if (offset + bytes > list[i].size)
        return ATT_ERROR_INVALID_ATTRIBUTE_VALUE_LENGTH;
    parts.index = i;
    memcpy(parts.data + offset, data, bytes);
    parts.bytes = offset + bytes;
    return 0;
}

static int on_write(hci_con_handle_t link, uint16_t handle, uint16_t mode, uint16_t offset, uint8_t *data,
                    uint16_t bytes) {
    int i = parts.index;
    if (mode == ATT_TRANSACTION_MODE_ACTIVE)
        return on_part(find(handle, false), offset, data, bytes);
    if (mode != ATT_TRANSACTION_MODE_NONE) {  // VALIDATE is the last chance for an error
        parts.index = -1;
        return mode == ATT_TRANSACTION_MODE_VALIDATE && i >= 0 ? deliver(i, parts.data, parts.bytes) : 0;
    }
    i = find(handle, false);
    if (i >= 0)
        return deliver(i, data, bytes);
    i = find(handle, true);
    if (i < 0)
        return ATT_ERROR_INVALID_HANDLE;
    if (bytes != 2)
        return ATT_ERROR_INVALID_ATTRIBUTE_VALUE_LENGTH;
    list[i].subscribed = little_endian_read_16(data, 0);
    return 0;
}

void bt_gatt_link(hci_con_handle_t handle) {
    client = handle;
    parts.index = -1;
    for (uint32_t i = 0; i < count; i++)
        list[i].subscribed = 0;  // BTstack sets it again for a bonded device
}

void bt_gatt_begin(const char *name) {
    att_db_util_init();
    att_db_util_add_service_uuid16(0x1800);  // GAP, with the name
    att_db_util_add_characteristic_uuid16(0x2a00, ATT_PROPERTY_READ, ATT_SECURITY_NONE, ATT_SECURITY_NONE,
                                          (uint8_t *)name, strlen(name));
    att_server_init(att_db_util_get_address(), on_read, on_write);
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

static bool same_service(const bt_characteristic_t *a, const bt_characteristic_t *b) {
    return a->service_bytes == b->service_bytes && !memcmp(a->service, b->service, a->service_bytes);
}

// Returns the slot
CYW_CALL(int, bt_gatt_add, const bt_characteristic_t *c) {
    static const uint16_t properties[][2] = {
        {CYW_GATT_READ, ATT_PROPERTY_READ},
        {CYW_GATT_WRITE, ATT_PROPERTY_WRITE},
        {CYW_GATT_WRITE_NO_RESPONSE, ATT_PROPERTY_WRITE_WITHOUT_RESPONSE},
        {CYW_GATT_NOTIFY, ATT_PROPERTY_NOTIFY},
        {CYW_GATT_INDICATE, ATT_PROPERTY_INDICATE},
    };
    enum { MOST_DB_BYTES = 24 + 27 + 22 + 10 + 2 };  // service, characteristic, value, configuration, end
    static bt_characteristic_t last;
    if (count == CYW_BT_CHARACTERISTICS || c->size > LONGEST)
        return -EINVAL;
    bt_ring_t rx = {0}, tx;
    bool writable = c->flags & (CYW_GATT_WRITE | CYW_GATT_WRITE_NO_RESPONSE);
    uint32_t was = used, queue = c->flags & (CYW_GATT_NOTIFY | CYW_GATT_INDICATE) ? c->queue : 0;
    uint8_t *value = reserve(c->size);
    if (!value || !reserve_ring(&tx, queue, c->size) || (writable && !reserve_ring(&rx, c->queue, c->size)) ||
        att_db_util_get_size() + MOST_DB_BYTES > MAX_ATT_DB_SIZE) {
        used = was;
        return -ENOMEM;
    }
    uint32_t i = count;
    uint8_t security = c->flags & CYW_GATT_AUTHENTICATED ? ATT_SECURITY_AUTHENTICATED
                       : c->flags & CYW_GATT_ENCRYPTED   ? ATT_SECURITY_ENCRYPTED
                                                         : ATT_SECURITY_NONE;
    uint16_t p = ATT_PROPERTY_DYNAMIC;
    for (uint32_t k = 0; k < sizeof properties / sizeof *properties; k++)
        if (c->flags & properties[k][0])
            p |= properties[k][1];
    if (!i || !same_service(c, &last)) {
        if (c->service_bytes == 2)
            att_db_util_add_service_uuid16(big_endian_read_16(c->service, 0));
        else
            att_db_util_add_service_uuid128(c->service);
    }
    last = *c;
    if (!i)
        first = *c;
    list[i].handle =
        c->uuid_bytes == 2
            ? att_db_util_add_characteristic_uuid16(big_endian_read_16(c->uuid, 0), p, security, security, NULL, 0)
            : att_db_util_add_characteristic_uuid128(c->uuid, p, security, security, NULL, 0);
    list[i].flags = c->flags;
    list[i].size = c->size;
    list[i].value = value;
    bt_take_slot(BT_GATT_SLOT + i, BT_CONNECTED, rx, tx);
    bt_status[BT_GATT_SLOT + i].longest = c->size;
    count++;
    return BT_GATT_SLOT + i;
}

uint32_t bt_gatt_first_service(uint8_t to[16], uint8_t *type) {
    for (int i = 0; i < first.service_bytes; i++)
        to[i] = first.service[first.service_bytes - 1 - i];
    *type = first.service_bytes == 2 ? 0x02 : 0x06;  // incomplete list, there may be more
    return first.service_bytes;
}

// The next value from the Pico. false: none, or BTstack cannot send now and the value stays in the ring
static bool step(int i, uint8_t *data) {
    uint32_t bytes;
    int slot = BT_GATT_SLOT + i;
    if (!bt_tx_message(slot, data, &bytes))
        return false;
    if (client != HCI_CON_HANDLE_INVALID && list[i].subscribed) {
        uint32_t n = btstack_min(bytes, att_server_get_mtu(client) - 3);  // the rest can be read
        uint8_t e = list[i].subscribed & 1 ? att_server_notify(client, list[i].handle, data, n)
                                           : att_server_indicate(client, list[i].handle, data, n);
        if (e == BTSTACK_ACL_BUFFERS_FULL || e == ATT_HANDLE_VALUE_INDICATION_IN_PROGRESS)
            return false;
    }
    set_value(i, data, bytes);
    bt_tx_done(slot, bt_message_bytes(bytes));
    return true;
}

void bt_gatt_step(void) {
    static uint8_t data[LONGEST];
    for (uint32_t i = 0; i < count; i++)
        while (step(i, data)) {
        }
}
