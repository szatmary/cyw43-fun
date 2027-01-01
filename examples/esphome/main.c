// The board in Home Assistant, like an ESPHome device: its LED as a light, the temperature of the RP2040, and a
// button that makes the LED blink. Commands on USB, with Enter:
//   d my-name        name of the device in the network, before w. Without it: cyw43-fun
//   k base64         the key that Home Assistant asks for, 32 bytes: openssl rand -base64 32
//   n my network     its name
//   w my password    joins. All of this stays in the RAM, and nothing of key and password is shown
//   l                leaves the network
//   s                shows how it is
#include <stdio.h>
#include <string.h>
#include "cyw_esphome.h"
#include "hardware/adc.h"
#include "pico/cyw43_arch.h"
#include "pico/stdlib.h"

enum { LAMP, TEMPERATURE, BLINK, UPTIME };
static const esphome_entity_t entities[] = {
    [LAMP] = {ESPHOME_LIGHT, "LED"},
    [TEMPERATURE] = {ESPHOME_SENSOR, "Chip temperature", .unit = "\u00b0C", .device_class = "temperature",
                     .state_class = ESPHOME_MEASUREMENT, .decimals = 1, .category = ESPHOME_DIAGNOSTIC},
    [BLINK] = {ESPHOME_BUTTON, "Blink", .device_class = "identify"},
    [UPTIME] = {ESPHOME_SENSOR, "Uptime", .unit = "s", .device_class = "duration",
                .state_class = ESPHOME_TOTAL_INCREASING, .category = ESPHOME_DIAGNOSTIC},
};

static int device = -1;
static esphome_state_t lamp;

static void led(bool on) {
    cyw43_arch_gpio_put(CYW43_WL_GPIO_LED_PIN, on);
}

// ---- Home Assistant -----------------------------------------------------------------------------

static void publish_sensors(void) {
    static absolute_time_t next;
    if (!time_reached(next))
        return;
    next = make_timeout_time_ms(10000);
    float volts = adc_read() * 3.3f / 4096;
    if (esphome_publish(device, TEMPERATURE, 27 - (volts - 0.706f) / 0.001721f) ||
        esphome_publish(device, UPTIME, to_ms_since_boot(get_absolute_time()) / 1000))
        printf("not published: %s\n", strerror(errno));
}

static void do_command(const esphome_command_t *c) {
    if (c->entity == BLINK) {
        for (int i = 0; i < 6; i++) {
            led(i % 2 == 0);
            sleep_ms(100);
        }
        led(lamp.on);
        esphome_log(device, ESPHOME_INFO, "blinked");
    } else if (c->entity == LAMP) {
        esphome_light_apply(&lamp, c);
        led(lamp.on);
        esphome_publish_light(device, LAMP, &lamp);
    }
    printf("%s\n", entities[c->entity].name);
}

// ---- Commands on USB ----------------------------------------------------------------------------

static char name[ESPHOME_DEVICE_NAME_MAX + 1] = "cyw43-fun", key[45], ssid[33];

static void open_device(void) {
    device = esphome_open(&(esphome_device_info_t){.name = name, .model = "Pico W example", .version = "1.0", .key = key,
                                                   .entities = entities, .count = count_of(entities)});
    memset(key, 0, sizeof key);
    if (device < 0 || cyw_nonblock(device, true) || esphome_publish_light(device, LAMP, &lamp))
        printf("no device: %s\n", errno == EINVAL ? "name or key is not right" : strerror(errno));
}

static void join(const char *password) {
    cyw_net_info_t info;
    char ip[INET_ADDRSTRLEN];
    if (device < 0)
        open_device();
    if (device < 0)
        return;
    if (cyw_net_join(ssid, password, 30000) || cyw_net_info(&info))
        printf("not joined: %s\n", strerror(errno));
    else
        printf("%s port %d\n", inet_ntop(AF_INET, &info.ip, ip, sizeof ip), ESPHOME_PORT);
}

static void show(void) {
    uint32_t now = 0;
    esphome_time(device, &now);
    printf("clients %d, LED %d, time %lu\n", esphome_clients(device), lamp.on, now);
}

static void command(char *line) {
    char *text = line[0] && line[1] == ' ' ? line + 2 : "";
    if (line[0] == 'd')
        snprintf(name, sizeof name, "%s", text);
    else if (line[0] == 'k')
        snprintf(key, sizeof key, "%s", text);
    else if (line[0] == 'n')
        snprintf(ssid, sizeof ssid, "%s", text);
    else if (line[0] == 'w')
        join(text);
    else if (line[0] == 'l') {
        if (device >= 0)
            cyw_closesocket(device);
        device = -1;
        cyw_net_leave();
        printf("left\n");
    } else if (line[0] == 's')
        show();
    else
        printf("commands: d, k, n, w, l, s\n");
}

static void read_commands(void) {
    static char line[200];
    static size_t n;
    int c = getchar_timeout_us(0);
    if (c == PICO_ERROR_TIMEOUT)
        return;
    if (c != '\r' && c != '\n') {
        if (n < sizeof line - 1)
            line[n++] = c;
        return;
    }
    line[n] = 0;
    if (n)
        command(line);
    memset(line, 0, sizeof line);
    n = 0;
}

int main(void) {
    stdio_init_all();
    adc_init();
    adc_set_temp_sensor_enabled(true);
    adc_select_input(4);
    int e = cyw_net_start();
    if (e)
        panic("cyw_net_start: %d", e);
    for (;;) {
        read_commands();
        if (device < 0)
            continue;
        publish_sensors();
        esphome_command_t c;
        if (!esphome_receive(device, &c))
            do_command(&c);
        else if (errno != EAGAIN)
            panic("esphome_receive: %s", strerror(errno));
    }
}
