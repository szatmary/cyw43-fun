// SPDX-License-Identifier: MIT
// The platform of BTstack: time, packets, and keys. The Bluetooth firmware and this program exchange
// HCI packets in two rings that the Wi-Fi firmware has allocated; the Pico has started the Bluetooth
// firmware. The protocol of the rings is the one of host/cyw_hci.c.
#include "parts.h"
#include "btstack_run_loop_base.h"
#include "rom.h"

void bt_assert(const char *file, int line) {
    printf("BTstack: %s:%d\n", file, line);
    __builtin_trap();  // the Pico gets the report of a crash
}

// ---- Time ---------------------------------------------------------------------------------------

static void set_timer(btstack_timer_source_t *t, uint32_t ms) {
    t->timeout = cyw_time_ms() + ms;
}

static void nothing(void) {}

const btstack_run_loop_t bt_run_loop = {
    .init = btstack_run_loop_base_init,
    .add_data_source = btstack_run_loop_base_add_data_source,
    .remove_data_source = btstack_run_loop_base_remove_data_source,
    .enable_data_source_callbacks = btstack_run_loop_base_enable_data_source_callbacks,
    .disable_data_source_callbacks = btstack_run_loop_base_disable_data_source_callbacks,
    .set_timer = set_timer,
    .add_timer = btstack_run_loop_base_add_timer,
    .remove_timer = btstack_run_loop_base_remove_timer,
    .get_time_ms = cyw_time_ms,
    .poll_data_sources_from_irq = nothing,
    .execute_on_main_thread = btstack_run_loop_base_add_callback,
};

#if CYW_BT_BONDING
// ---- AES ----------------------------------------------------------------------------------------

// The firmware has put the numbers of rounds at 0x3c0, where the ROM wants them
void btstack_aes128_calc(const uint8_t *key, const uint8_t *from, uint8_t *to) {
    uint32_t schedule[60];
    uint32_t rounds = CYW_ROM(ROM_AES_KEY_ENCRYPT, (uint32_t)schedule, key, 128);
    CYW_ROM(ROM_AES_ENCRYPT, (uint32_t)schedule, rounds, from, to);
}
#endif

// ---- HCI packets --------------------------------------------------------------------------------

enum { RING = 0x1000, AT_ONCE = 8 };
typedef struct {
    uint8_t send[RING], recv[RING];
    volatile uint32_t send_in, send_out, recv_in, recv_out;
} rings_t;

static rings_t *rings;
static uint32_t host_control;
static void (*on_packet)(uint8_t type, uint8_t *packet, uint16_t bytes);
static uint8_t room[HCI_INCOMING_PRE_BUFFER_SIZE + HCI_INCOMING_PACKET_BUFFER_SIZE] __attribute__((aligned(4)));

static void kick(void) {
    __asm volatile("dsb" ::: "memory");
    host_control ^= CC_BT_HOST_CTRL_DATA_VALID_M;
    REG32(CC_BT_HOST_CTRL) = host_control;
}

static uint32_t put(uint32_t at, const void *from, uint32_t bytes) {
    uint32_t first = btstack_min(bytes, RING - at);
    memcpy(rings->send + at, from, first);
    memcpy(rings->send, (const uint8_t *)from + first, bytes - first);
    return (at + ((bytes + 3) & ~3u)) % RING;
}

static void get(uint32_t at, void *to, uint32_t bytes) {
    at %= RING;
    uint32_t first = btstack_min(bytes, RING - at);
    memcpy(to, rings->recv + at, first);
    memcpy((uint8_t *)to + first, rings->recv, bytes - first);
}

static int send_packet(uint8_t type, uint8_t *packet, int bytes) {  // before it: length (3 bytes), type
    uint32_t in = rings->send_in, head = bytes | (uint32_t)type << 24, start = cyw_time_us();
    while ((rings->send_out - in - 4) % RING < bt_message_bytes(bytes))
        if (cyw_time_us() - start > 100000) {
            printf("Bluetooth: the firmware takes no packets\n");
            bt_health.hci_error++;
            return -1;
        }
    in = put(in, &head, 4);
    in = put(in, packet, bytes);
    bt_publish();
    rings->send_in = in;
    kick();
    bt_health.hci_out++;
    return 0;
}

static bool receive_packet(void) {
    uint32_t out = rings->recv_out, have = (rings->recv_in - out) % RING, head;
    if (have < 4)
        return false;
    get(out, &head, 4);
    uint32_t bytes = head & 0xffffff;
    if (bytes > HCI_INCOMING_PACKET_BUFFER_SIZE) {
        printf("Bluetooth: a packet of %lu bytes\n", bytes);
        bt_assert(__FILE_NAME__, __LINE__);  // the rings are broken
    }
    if (have < bt_message_bytes(bytes))
        return false;
    uint8_t *packet = room + HCI_INCOMING_PRE_BUFFER_SIZE;
    get(out + 4, packet, bytes);
    bt_publish();
    rings->recv_out = (out + bt_message_bytes(bytes)) % RING;
    kick();
    bt_health.hci_in++;
    on_packet(head >> 24, packet, bytes);
    return true;
}

static void transport_init(const void *config) {}

static int transport_open(void) {
    rings = CYW_WIFI_RAM(REG32(CC_BT_BUFFER));
    host_control = REG32(CC_BT_HOST_CTRL);
    return !(REG32(CC_BT_CTRL) & CC_BT_CTRL_FW_READY_M);
}

static int transport_close(void) {
    rings = NULL;
    return 0;
}

static void set_handler(void (*f)(uint8_t, uint8_t *, uint16_t)) {
    on_packet = f;
}

const hci_transport_t bt_transport = {
    .name = "Wi-Fi RAM",
    .init = transport_init,
    .open = transport_open,
    .close = transport_close,
    .register_packet_handler = set_handler,
    .send_packet = send_packet,
};

static void address_command(bd_addr_t address, uint8_t *command) {
    command[0] = 0x01;  // of the vendor: 0xfc01
    command[1] = 0xfc;
    command[2] = 6;
    reverse_bd_addr(address, &command[3]);
}

const btstack_chipset_t bt_chipset = {.name = "CYW43", .set_bd_addr_command = address_command};

void bt_port_step(void) {
    for (int i = 0; i < AT_ONCE && rings && receive_packet(); i++) {
    }
    btstack_run_loop_base_process_timers(cyw_time_ms());
    btstack_run_loop_base_execute_callbacks();
}

bool bt_port_idle(void) {
    return !rings || rings->recv_in == rings->recv_out;
}

#if CYW_BT_BONDING
// ---- Keys ---------------------------------------------------------------------------------------

CYW_SHARED(bt_keys_t, bt_keys);  // the Pico loads and saves it

typedef struct {
    uint32_t tag, bytes;
} record_t;

static record_t *find(uint32_t tag) {
    for (uint32_t at = 0; at < bt_keys.used;) {
        record_t *r = (record_t *)(bt_keys.data + at);
        if (r->tag == tag)
            return r;
        at += sizeof *r + ((r->bytes + 3) & ~3u);
    }
    return NULL;
}

static void change(void) {
    bt_publish();
    bt_keys.changes++;
    bt_publish();
}

static int get_tag(void *context, uint32_t tag, uint8_t *to, uint32_t size) {
    record_t *r = find(tag);
    if (!r)
        return 0;
    if (to)
        memcpy(to, r + 1, btstack_min(size, r->bytes));
    return r->bytes;
}

static void drop(record_t *r) {
    uint32_t whole = sizeof *r + ((r->bytes + 3) & ~3u), *to = (uint32_t *)r;
    const uint32_t *from = to + whole / 4, *end = (uint32_t *)(bt_keys.data + bt_keys.used);
    while (from < end)
        *to++ = *from++;
    bt_keys.used -= whole;
}

static void delete_tag(void *context, uint32_t tag) {
    record_t *r = find(tag);
    if (!r)
        return;
    change();
    drop(r);
    change();
}

static int store_tag(void *context, uint32_t tag, const uint8_t *data, uint32_t bytes) {
    record_t *r = find(tag);
    uint32_t whole = sizeof *r + ((bytes + 3) & ~3u), old = r ? sizeof *r + ((r->bytes + 3) & ~3u) : 0;
    if (bt_keys.used - old + whole > sizeof bt_keys.data) {
        printf("Bluetooth: no room for keys\n");
        return 1;
    }
    change();
    if (r)
        drop(r);
    r = (record_t *)(bt_keys.data + bt_keys.used);
    *r = (record_t){tag, bytes};
    memcpy(r + 1, data, bytes);
    bt_keys.used += whole;
    change();
    return 0;
}

const btstack_tlv_t bt_tlv = {.get_tag = get_tag, .store_tag = store_tag, .delete_tag = delete_tag};
#endif
