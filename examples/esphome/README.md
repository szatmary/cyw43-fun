# The board in Home Assistant

The Pico W appears in [Home Assistant](https://www.home-assistant.io) like an ESPHome device, and its LED, the temperature of the RP2040 and a button can be used there. The protocol (ESPHome's "native API"), its encryption and the announcement in the network run in the Wi-Fi chip. The program on the Pico has a table and one file descriptor, see [cyw_esphome.h](../../modules/net/esphome/cyw_esphome.h):

```c
static const esphome_entity_t entities[] = {
    {ESPHOME_LIGHT, "LED"},
    {ESPHOME_SENSOR, "Temperature", .unit = "°C", .device_class = "temperature", .decimals = 1},
};
int fd = esphome_open(&(esphome_device_info_t){.name = "my-lamp", .key = key, .entities = entities, .count = 2});
esphome_publish(fd, 1, 21.5f);
while (!esphome_receive(fd, &command))
    ...
```

There are binary sensors, sensors, switches, lights (on/off, brightness, color), buttons, numbers and text sensors.

## Usage

Build the examples with `-DCYW_NET_ESPHOME=ON`. Make a key with `openssl rand -base64 32`. Enter name, key, network and password over USB; the commands are at the top of `main.c`. They are kept only in RAM. Home Assistant should then offer the device by itself under "Settings", "Devices & services", and ask for the key. Otherwise add the integration "ESPHome" with the address that the program prints.

## What the device says about itself

It is no ESPHome firmware and does not claim to be one. In Home Assistant the manufacturer is `cyw43-fun` and the model is the one that the program gives.

| field | sent | why |
|---|---|---|
| API version | 1.10 | the client uses it to know the messages of the device |
| ESPHome version | `cyw43-fun` | Home Assistant shows it behind the version of your program. It compares it only for devices with Bluetooth proxy, which this is not |
| project | `cyw43-fun.<model>` and your version | Home Assistant makes manufacturer and model of it |
| MAC address | the board's | Home Assistant knows the device by it |

## Test results

On a Pico W, with aioesphomeapi 46.38 (the client library of Home Assistant) on a Mac in the same network, one run:

- Found with multicast DNS, and gone from the list after the command `l`.
- From a command for the light to its new state at the client: 10 ms (median of 200, longest 124 ms).
- A new encrypted connection: 95 ms (median of 20, longest 142 ms). The main loop of the chip was never busy for more than 7 ms at a time.
- A wrong key and a client without encryption are refused with the errors that make Home Assistant ask for the key. A fourth client is refused.
- After 30 connections with random or incomplete data, the first client still got its states and new ones could connect.

`tests/esphome_native.py` tests all types of entities, with and without encryption, on a PC.

**Not tested with Home Assistant itself**, only with its client library and by reading its ESPHome integration.

## Limitations

- No updates over the network (OTA): that is another protocol of ESPHome. Home Assistant cannot install anything on the device.
- No YAML, no services, covers, fans, climate, cameras, voice or Bluetooth proxy. Lights have no white channel, color temperature or effects.
- One device for each board, at most 32 entities and 3 clients at a time (`ESPHOME_ENTITIES`, `CYW_NET_ESPHOME_CLIENTS`).
- The key is the only protection: who has it can read and switch everything. `.plain = true` turns encryption off. Then everybody in the network can.
- Somebody in the network who opens many connections can keep new clients out, but not read anything.
