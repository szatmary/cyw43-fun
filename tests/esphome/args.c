// What esphome_open() accepts: modules/net/esphome/esphome_args.c on a PC
#include <assert.h>
#include <stdio.h>
#include <string.h>
#define CYW_NET_NO_POSIX_NAMES
#include "esphome_args.h"

static const char good_key[] = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";  // 0, 1, 2 ... 31

static int device(esphome_device_info_t d) {
    esphome_setup_t s;
    return esphome_pack_device(&s, &d);
}

static int entity(esphome_entity_t e) {
    esphome_entity_setup_t s;
    return esphome_pack_entity(&s, &e);
}

int main(void) {
    char longer[300];
    memset(longer, 'x', sizeof longer);
    longer[299] = 0;

    esphome_setup_t s;
    assert(!esphome_pack_device(&s, &(esphome_device_info_t){.name = "my-lamp", .key = good_key}));
    for (int i = 0; i < 32; i++)
        assert(s.key[i] == i);
    assert(s.encrypted && s.port == 6053 && !strcmp(s.friendly_name, "my-lamp") && !strcmp(s.model, "Pico W"));
    assert(!device((esphome_device_info_t){.name = "a", .plain = true}));
    assert(device((esphome_device_info_t){.name = "a"}) == EINVAL);  // no key needs the word plain
    assert(device((esphome_device_info_t){.name = "a", .plain = true, .key = good_key}) == EINVAL);
    const char *names[] = {NULL, "", "A", "a b", "a.b", "-a", "a-", "a_b"};
    for (int i = 0; i < 8; i++)
        assert(device((esphome_device_info_t){.name = names[i], .key = good_key}) == EINVAL);
    assert(device((esphome_device_info_t){.name = longer, .key = good_key}) == EMSGSIZE);
    assert(device((esphome_device_info_t){.name = "a", .key = good_key, .model = "a.b"}) == EINVAL);
    assert(device((esphome_device_info_t){.name = "a", .key = good_key, .friendly_name = longer}) == EMSGSIZE);
    const char *keys[] = {"", "AAEC", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=",
                          "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8A", "AAECAwQFBgcICQoLDA0ODxAR*hMUFRYXGBkaGxwdHh8="};
    for (int i = 0; i < 6; i++)
        assert(device((esphome_device_info_t){.name = "a", .key = keys[i]}) == EINVAL);

    esphome_entity_setup_t e;
    assert(!esphome_pack_entity(&e, &(esphome_entity_t){ESPHOME_SENSOR, "T", .unit = "K", .icon = "i"}));
    assert(!memcmp(e.texts, "T\0K\0\0i\0", 7));
    assert(entity((esphome_entity_t){ESPHOME_SENSOR, NULL}) == EINVAL);
    assert(entity((esphome_entity_t){ESPHOME_SENSOR, ""}) == EINVAL);
    assert(entity((esphome_entity_t){ESPHOME_TYPES, "T"}) == EINVAL);
    assert(entity((esphome_entity_t){ESPHOME_NUMBER, "T"}) == EINVAL);  // no range
    assert(!entity((esphome_entity_t){ESPHOME_NUMBER, "T", .max = 1, .step = 1}));
    assert(entity((esphome_entity_t){ESPHOME_SENSOR, longer + 299 - 64}) == EMSGSIZE);
    assert(!entity((esphome_entity_t){ESPHOME_SENSOR, longer + 299 - 63, .icon = longer + 299 - 185}));
    assert(entity((esphome_entity_t){ESPHOME_SENSOR, longer + 299 - 63, .icon = longer + 299 - 186}) == EMSGSIZE);

    esphome_state_t l = {true, 0.5f, 1, 1, 1};
    esphome_light_apply(&l, &(esphome_command_t){.has = ESPHOME_HAS_COLOR, .state = {.red = 1}, .color_brightness = 0.5f});
    assert(l.on && l.value == 0.5f && l.red == 0.5f && l.green == 0);
    esphome_light_apply(&l, &(esphome_command_t){.has = ESPHOME_HAS_ON});
    assert(!l.on && l.red == 0.5f);
    puts("ok");
}
