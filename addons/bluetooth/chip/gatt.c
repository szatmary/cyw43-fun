// SPDX-License-Identifier: MIT
// The GATT server, see gatt.h
#include "parts.h"
#include "gatt.h"
#include "ble/att_db_util.h"
#include "ble/att_server.h"

enum { COUNT = CYW_BT_CHARACTERISTICS + CYW_BT_CHIP_CHARACTERISTICS };

static struct {
    const bt_gatt_user_t *user;
    void *arg;
    uint16_t handle;  // of the value; the configuration of the client follows it
    uint16_t flags, size, subscribed;
} list[COUNT];

static uint32_t count;
static hci_con_handle_t client;
static bt_characteristic_t first, last;  // the service of the first one is advertised
static void (*on_link)(bool connected);
static int indicated;                    // waits for the confirmation

static struct {  // a long value comes in parts
    int index;   // -1 = none
    uint32_t bytes;
    uint8_t data[BT_GATT_LONGEST];
} writing;

static struct {  // the value that is read, for its later parts too
    int index, result;       // index as above
    bool waits, answered;  // after BT_GATT_LATER
    uint8_t data[BT_GATT_LONGEST];
} reading;

static int find(uint16_t handle, bool configuration) {
    for (uint32_t i = 0; i < count; i++)
        if (list[i].handle + configuration == handle &&
            (!configuration || list[i].flags & (CYW_GATT_NOTIFY | CYW_GATT_INDICATE)))
            return i;
    return -1;
}

// ---- Calls of BTstack ---------------------------------------------------------------------------

// It asks for the length first, with to = NULL, then for the data
static uint16_t on_read(hci_con_handle_t link, uint16_t handle, uint16_t offset, uint8_t *to, uint16_t size) {
    int i = find(handle, true);
    if (i >= 0)
        return att_read_callback_handle_little_endian_16(list[i].subscribed, offset, to, size);
    i = find(handle, false);
    if (i < 0)
        return 0;
    bool have = reading.index == i && (offset || reading.waits || reading.answered);
    if (!to && !have) {
        reading.index = i;
        reading.result = list[i].user->read(list[i].arg, reading.data, sizeof reading.data);
        reading.waits = reading.result == BT_GATT_LATER;
    }
    if (reading.waits)
        return ATT_READ_RESPONSE_PENDING;
    reading.answered = false;
    if (reading.result < 0)
        return ATT_READ_ERROR_CODE_OFFSET - reading.result;
    return att_read_callback_handle_blob(reading.data, reading.result, offset, to, size);
}

static int deliver(int i, const uint8_t *data, uint32_t bytes) {
    return bytes > list[i].size ? ATT_ERROR_INVALID_ATTRIBUTE_VALUE_LENGTH
                                : list[i].user->write(list[i].arg, data, bytes);
}

static int on_part(int i, uint16_t offset, const uint8_t *data, uint16_t bytes) {
    if (i < 0)
        return ATT_ERROR_ATTRIBUTE_NOT_LONG;
    if (writing.index >= 0 && writing.index != i)
        return ATT_ERROR_PREPARE_QUEUE_FULL;
    if (writing.index < 0)
        writing.bytes = 0;
    if (offset != writing.bytes)
        return ATT_ERROR_INVALID_OFFSET;
    if (offset + bytes > list[i].size)
        return ATT_ERROR_INVALID_ATTRIBUTE_VALUE_LENGTH;
    writing.index = i;
    memcpy(writing.data + offset, data, bytes);
    writing.bytes = offset + bytes;
    return 0;
}

static int on_write(hci_con_handle_t link, uint16_t handle, uint16_t mode, uint16_t offset, uint8_t *data,
                    uint16_t bytes) {
    int i = writing.index;
    if (mode == ATT_TRANSACTION_MODE_ACTIVE)
        return on_part(find(handle, false), offset, data, bytes);
    if (mode != ATT_TRANSACTION_MODE_NONE) {  // VALIDATE is the last chance for an error
        writing.index = -1;
        return mode == ATT_TRANSACTION_MODE_VALIDATE && i >= 0 ? deliver(i, writing.data, writing.bytes) : 0;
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
    if (list[i].user->subscribed)
        list[i].user->subscribed(list[i].arg, list[i].subscribed);
    return 0;
}

static void on_event(uint8_t type, uint16_t channel, uint8_t *p, uint16_t bytes) {
    if (type == HCI_EVENT_PACKET && hci_event_packet_get_type(p) == ATT_EVENT_HANDLE_VALUE_INDICATION_COMPLETE &&
        !att_event_handle_value_indication_complete_get_status(p) && list[indicated].user->confirmed)
        list[indicated].user->confirmed(list[indicated].arg);
}

void bt_gatt_link(hci_con_handle_t handle) {
    client = handle;
    writing.index = reading.index = -1;
    reading.waits = reading.answered = false;
    for (uint32_t i = 0; i < count; i++) {  // BTstack sets it again for a bonded device
        if (list[i].subscribed && list[i].user->subscribed)
            list[i].user->subscribed(list[i].arg, 0);
        list[i].subscribed = 0;
    }
    if (on_link)
        on_link(handle != HCI_CON_HANDLE_INVALID);
}

void bt_gatt_on_link(void (*f)(bool connected)) {
    on_link = f;
}

void bt_gatt_disconnect(void) {
    if (client != HCI_CON_HANDLE_INVALID)
        gap_disconnect(client);
}

// ---- The table ----------------------------------------------------------------------------------

void bt_gatt_begin(const char *name) {
    att_db_util_init();
    att_db_util_add_service_uuid16(0x1800);  // GAP, with the name
    att_db_util_add_characteristic_uuid16(0x2a00, ATT_PROPERTY_READ, ATT_SECURITY_NONE, ATT_SECURITY_NONE,
                                          (uint8_t *)name, strlen(name));
    att_server_init(att_db_util_get_address(), on_read, on_write);
    att_server_register_packet_handler(on_event);
    bt_gatt_link(HCI_CON_HANDLE_INVALID);
}

static bool room_for(uint32_t bytes) {
    return att_db_util_get_size() + bytes <= MAX_ATT_DB_SIZE;
}

// Returns the handle of the value, 0 = no room
static uint16_t add(const bt_characteristic_t *c, uint16_t properties, const void *data, uint32_t bytes) {
    enum { MOST = 24 + 27 + 22 + 10 };  // service, characteristic, value, configuration
    static const uint16_t known[][2] = {
        {CYW_GATT_READ, ATT_PROPERTY_READ},
        {CYW_GATT_WRITE, ATT_PROPERTY_WRITE},
        {CYW_GATT_WRITE_NO_RESPONSE, ATT_PROPERTY_WRITE_WITHOUT_RESPONSE},
        {CYW_GATT_NOTIFY, ATT_PROPERTY_NOTIFY},
        {CYW_GATT_INDICATE, ATT_PROPERTY_INDICATE},
    };
    if (!room_for(MOST + bytes))
        return 0;
    for (uint32_t i = 0; i < sizeof known / sizeof *known; i++)
        if (c->flags & known[i][0])
            properties |= known[i][1];
    uint8_t security = c->flags & CYW_GATT_AUTHENTICATED ? ATT_SECURITY_AUTHENTICATED
                       : c->flags & CYW_GATT_ENCRYPTED   ? ATT_SECURITY_ENCRYPTED
                                                         : ATT_SECURITY_NONE;
    if (c->service_bytes != last.service_bytes || memcmp(c->service, last.service, c->service_bytes)) {
        if (c->service_bytes == 2)
            att_db_util_add_service_uuid16(big_endian_read_16(c->service, 0));
        else
            att_db_util_add_service_uuid128(c->service);
    }
    last = *c;
    if (!first.service_bytes)
        first = *c;
    return c->uuid_bytes == 2 ? att_db_util_add_characteristic_uuid16(big_endian_read_16(c->uuid, 0), properties,
                                                                      security, security, (uint8_t *)data, bytes)
                              : att_db_util_add_characteristic_uuid128(c->uuid, properties, security, security,
                                                                       (uint8_t *)data, bytes);
}

void bt_gatt_begin_service(void) {
    last.service_bytes = 0;
}

int bt_gatt_add_to(const bt_characteristic_t *c, const bt_gatt_user_t *user, void *arg) {
    if (!CYW_BT_BONDING && c->flags & (CYW_GATT_ENCRYPTED | CYW_GATT_AUTHENTICATED))
        return -EOPNOTSUPP;
    uint16_t handle = count < COUNT ? add(c, ATT_PROPERTY_DYNAMIC, NULL, 0) : 0;
    if (!handle)
        return -ENOMEM;
    list[count].handle = handle;
    list[count].flags = c->flags;
    list[count].size = c->size;
    list[count].user = user;
    list[count].arg = arg;
    return count++;
}

int bt_gatt_add_fixed(const bt_characteristic_t *c, const void *data, uint32_t bytes) {
    return add(c, 0, data, bytes) ? 0 : -ENOMEM;
}

int bt_gatt_add_descriptor(const uint8_t uuid[16], const void *data, uint32_t bytes) {
    enum { HEAD = 22 };
    if (!room_for(HEAD + bytes))
        return -ENOMEM;
    att_db_util_add_descriptor_uuid128(uuid, ATT_PROPERTY_READ, ATT_SECURITY_NONE, ATT_SECURITY_NONE, (uint8_t *)data,
                                       bytes);
    return 0;
}

uint32_t bt_gatt_first_service(uint8_t to[16], uint8_t *type) {
    for (int i = 0; i < first.service_bytes; i++)
        to[i] = first.service[first.service_bytes - 1 - i];
    *type = first.service_bytes == 2 ? 0x02 : 0x06;  // incomplete list, there may be more
    return first.service_bytes;
}

// ---- Sending ------------------------------------------------------------------------------------

void bt_gatt_answer(int index, int result) {
    if (!reading.waits || reading.index != index)
        return;  // the connection has ended
    reading.result = result;
    reading.waits = false;
    reading.answered = true;
    att_server_response_ready(client);
}

uint32_t bt_gatt_mtu(void) {
    return client == HCI_CON_HANDLE_INVALID ? 0 : att_server_get_mtu(client);
}

int bt_gatt_send(int index, const void *data, uint32_t bytes) {
    if (client == HCI_CON_HANDLE_INVALID || !list[index].subscribed)
        return -ENOTCONN;
    bool indicate = !(list[index].subscribed & 1);
    uint32_t n = btstack_min(bytes, bt_gatt_mtu() - 3);
    uint8_t e = indicate ? att_server_indicate(client, list[index].handle, data, n)
                         : att_server_notify(client, list[index].handle, data, n);
    if (e == BTSTACK_ACL_BUFFERS_FULL || e == ATT_HANDLE_VALUE_INDICATION_IN_PROGRESS)
        return -EAGAIN;
    if (e)
        return -ENOTCONN;
    if (indicate)
        indicated = index;
    return 0;
}

void bt_gatt_advertise(const void *data, uint32_t bytes, const void *response, uint32_t response_bytes, uint32_t ms) {
    static uint8_t advertising[31], answer[31];  // BTstack keeps only the addresses
    bd_addr_t nobody = {0};
    btstack_assert(bytes <= sizeof advertising && response_bytes <= sizeof answer);
    memcpy(advertising, data, bytes);
    memcpy(answer, response, response_bytes);
    gap_advertisements_set_params(ms * 8 / 5, ms * 8 / 5, 0, 0, nobody, 7, 0);
    gap_advertisements_set_data(bytes, advertising);
    gap_scan_response_set_data(response_bytes, answer);
    gap_advertisements_enable(true);
}
