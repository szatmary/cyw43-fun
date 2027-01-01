// SPDX-License-Identifier: MIT
// What tests/mqtt_native.py runs to test the whole client: mqtt.c and the engine, on the stand-in for the chip in ../pc.
// Each line of stdin is one call; the answer is its result and errno, and for a message its topic, flags and data.
#include <stdio.h>
#include "pc.h"
#include <string.h>
#include "cyw_mqtt.h"
#include "driver.h"

int main(void) {
    static char line[200], topic[100], data[20000];
    static mqtt_message_t m;
    int fd, a, b;
    setvbuf(stdout, NULL, _IOLBF, 0);
    while (fgets(line, sizeof line, stdin)) {
        int r = -1;
        errno = 0;
        m.topic[0] = 0;
        if (sscanf(line, "open %d %d %d", &a, &b, &fd) == 3)
            r = mqtt_open("127.0.0.1", a, &(mqtt_options_t){.keep_alive_s = b, .persistent = fd});
        else if (sscanf(line, "publish %d %99s %d %d", &fd, topic, &a, &b) == 4) {  // a bytes, QoS b
            for (int i = 0; i < a; i++)
                data[i] = a + i % 251;
            r = mqtt_publish(fd, topic, data, a, b, false);
        } else if (sscanf(line, "subscribe %d %99s %d", &fd, topic, &a) == 3)
            r = mqtt_subscribe(fd, topic, a);
        else if (sscanf(line, "receive %d", &fd) == 1)
            r = mqtt_receive(fd, &m, data, sizeof data);
        else if (sscanf(line, "reconnect %d", &fd) == 1)
            r = mqtt_reconnect(fd);
        else if (sscanf(line, "flush %d", &fd) == 1)
            r = mqtt_flush(fd);
        else if (sscanf(line, "close %d", &fd) == 1)
            r = cyw_closesocket(fd);
        else if (sscanf(line, "nonblock %d %d", &fd, &a) == 2)
            r = cyw_nonblock(fd, a);
        else if (sscanf(line, "events %d", &fd) == 1)
            r = driver_events(fd);
        else if (sscanf(line, "busy %d", &a) == 1)
            driver_busy(a), r = 0;
        else
            return 2;
        int e = errno;
        driver_busy(2);  // the real chip does not wait for our next call either
        printf("%d %s", r, r < 0 ? strerror(e) : "-");
        if (*m.topic) {
            printf("\t%s\t%d%d%d\t", m.topic, m.qos, m.retain, m.again);
            for (int i = 0; i < r; i++)
                printf("%02x", (uint8_t)data[i]);
        }
        printf("\n");
    }
    return 0;
}
