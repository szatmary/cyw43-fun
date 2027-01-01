// SPDX-License-Identifier: MIT
// The calls of cyw_esphome.h on the Pico: hands records to the chip, see esphome_types.h and chip/esphome.c.
#include <string.h>
#include "pico/rand.h"
#include "../../pico/sockets/socket.h"
#include "cyw_esphome.h"
#include "esphome_args.h"

static uint8_t types[ESPHOME_ENTITIES];  // of the one device
static int count;

static int check(int fd) {
    return net_valid(fd) && net_fds[fd].records == NET_ESPHOME ? 0 : net_fail(EBADF);
}

// ---- Opening ------------------------------------------------------------------------------------

static int set_up(int fd, const esphome_device_info_t *device) {
    esphome_setup_t setup;
    cyw_net_info_t info;
    int r = 0, e = esphome_pack_device(&setup, device), on = 1;
    if (e)
        return net_fail(e);
    if (cyw_net_info(&info))
        return -1;
    memcpy(setup.mac, info.mac, sizeof setup.mac);
    for (int i = 0; i < 4; i++) {
        uint64_t random = get_rand_64();
        memcpy(setup.seed + 8 * i, &random, sizeof random);
    }
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(setup.port)};
    if (cyw_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on) || cyw_bind(fd, (struct sockaddr *)&a, sizeof a))
        return -1;
    e = cyw_net_chip_esphome_open(fd, &setup, &r);
    memset(&setup, 0, sizeof setup);
    if (net_outcome(e, r) < 0)
        return -1;
    for (count = 0; count < device->count; count++) {
        esphome_entity_setup_t entity;
        e = esphome_pack_entity(&entity, &device->entities[count]);
        if (e)
            return net_fail(e);
        e = cyw_net_chip_esphome_add(&entity, &r);
        if (net_outcome(e, r) < 0)
            return -1;
        types[count] = entity.type;
    }
    net_fds[fd].records = NET_ESPHOME;
    if (cyw_listen(fd, CYW_NET_ESPHOME_CLIENTS))
        return -1;
    e = cyw_net_chip_esphome_start(fd, &r);
    return net_outcome(e, r);
}

int esphome_open(const esphome_device_info_t *device) {
    if (device->count < 0 || device->count > ESPHOME_ENTITIES)
        return net_fail(EINVAL);
    int fd = cyw_socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || !set_up(fd, device))
        return fd;
    int e = errno;
    cyw_closesocket(fd);
    return net_fail(e);
}

// ---- To the clients -----------------------------------------------------------------------------

static int send_record(int fd, uint32_t entity, uint32_t level, const void *data, uint32_t bytes) {
    esphome_record_t r = {entity, bytes, level};
    uint32_t all = sizeof r + ((bytes + 3) & ~3u);
    for (net_wait_t w = net_wait_begin(net_fds[fd].tx_timeout_ms);;) {
        net_status_t s;
        if (net_look(fd, &s))
            return -1;
        if (all <= CYW_NET_TX_BYTES - (net_fds[fd].tx_in - s.tx_out))
            break;
        if (net_fds[fd].nonblocking)
            return net_fail(EAGAIN);
        if (net_wait_more(&w, EAGAIN))
            return -1;
    }
    net_ring_write(fd, net_fds[fd].tx_in, &r, sizeof r);
    net_ring_write(fd, net_fds[fd].tx_in + sizeof r, data, bytes);
    net_fds[fd].tx_in += all;
    return net_tell(fd);
}

static int type_of(int fd, int entity) {
    if (check(fd))
        return -1;
    return entity >= 0 && entity < count ? types[entity] : net_fail(EINVAL);
}

int esphome_publish(int fd, int entity, float value) {
    int type = type_of(fd, entity);
    if (type < 0)
        return -1;
    bool has_value = type == ESPHOME_SENSOR || type == ESPHOME_NUMBER;
    if (!has_value && type != ESPHOME_BINARY_SENSOR && type != ESPHOME_SWITCH)
        return net_fail(EINVAL);
    esphome_state_t s = {.on = !has_value && value != 0, .value = has_value ? value : 0};
    return send_record(fd, entity, 0, &s, sizeof s);
}

int esphome_publish_light(int fd, int entity, const esphome_state_t *state) {
    int type = type_of(fd, entity);
    if (type < 0)
        return -1;
    return type == ESPHOME_LIGHT ? send_record(fd, entity, 0, state, sizeof *state) : net_fail(EINVAL);
}

int esphome_publish_text(int fd, int entity, const char *text) {
    int type = type_of(fd, entity);
    if (type < 0)
        return -1;
    if (type != ESPHOME_TEXT_SENSOR)
        return net_fail(EINVAL);
    size_t n = strlen(text);
    return n > ESPHOME_TEXT_MAX ? net_fail(EMSGSIZE) : send_record(fd, entity, 0, text, n);
}

int esphome_log(int fd, int level, const char *text) {
    if (check(fd))
        return -1;
    size_t n = strlen(text);
    if (level < ESPHOME_ERROR || level > 7)
        return net_fail(EINVAL);
    return n > ESPHOME_TEXT_MAX ? net_fail(EMSGSIZE) : send_record(fd, ESPHOME_LOG, level, text, n);
}

// ---- From the clients ---------------------------------------------------------------------------

int esphome_receive(int fd, esphome_command_t *command) {
    if (check(fd))
        return -1;
    for (net_wait_t w = net_wait_begin(net_fds[fd].rx_timeout_ms);;) {
        net_status_t s;
        if (net_look(fd, &s))
            return -1;
        if (s.rx_in != net_fds[fd].rx_out) {
            net_ring_read(fd, net_fds[fd].rx_out, command, sizeof *command);
            net_fds[fd].rx_out += sizeof *command;
            return net_tell(fd);
        }
        if (net_fds[fd].nonblocking)
            return net_fail(EAGAIN);
        if (net_wait_more(&w, EAGAIN))
            return -1;
    }
}

int esphome_clients(int fd) {
    net_status_t s;
    return check(fd) || net_look(fd, &s) ? -1 : (int)s.head;
}

int esphome_time(int fd, uint32_t *seconds) {
    if (check(fd))
        return -1;
    if (cyw_net_chip_esphome_time(seconds))
        return net_fail(EIO);
    return *seconds ? 0 : net_fail(EAGAIN);
}
