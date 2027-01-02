// Multicast DNS of addons/mdns on a PC, with lwIP (lwip.c) or our own TCP/IP (tip.c). mdns_native.py sends commands to stdin;
// time stands still between them. Every frame that goes out is a line "frame <hex>", and every command ends with "ok <result>".
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "net_mdns.h"
#include "stack.h"

void frame_out(const uint8_t *b, uint32_t bytes) {
    printf("frame ");
    for (uint32_t i = 0; i < bytes; i++)
        printf("%02x", b[i]);
    printf("\n");
}

static void frame_in(const char *hex) {
    static uint8_t b[1600];
    uint32_t bytes = strlen(hex) / 2;
    for (uint32_t i = 0; i < bytes; i++) {
        unsigned v;
        sscanf(hex + 2 * i, "%2x", &v);
        b[i] = v;
    }
    stack_frame(b, bytes);
}

static char line[8192], *at;
static char *word(void) {  // up to a tab
    char *w = at, *end = w + strcspn(w, "\t");
    at = *end ? end + 1 : end;
    *end = 0;
    return w;
}

static void texts(mdns_txt_t *t) {
    while (*at)
        if (!mdns_txt_put(t, word()))
            printf("too long\n");
}

int main(void) {
    stack_begin();
    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\n")] = 0;
        at = line;
        char *c = word();
        int r = 0;
        if (!strcmp(c, "address"))
            stack_address(word());  // in 10.0.0.0/24
        else if (!strcmp(c, "wait"))
            stack_wait(atoi(word()));
        else if (!strcmp(c, "frame"))
            frame_in(word());
        else if (!strcmp(c, "host"))
            r = net_mdns_host(word());
        else if (!strcmp(c, "add")) {
            mdns_service_t s = {0};
            strncpy(s.name, word(), sizeof s.name);
            strncpy(s.type, word(), sizeof s.type);
            s.port = atoi(word());
            texts(&s.txt);
            r = net_mdns_add(&s);
        } else if (!strcmp(c, "raw")) {  // a TXT record that is malformed
            mdns_txt_t t = {.bytes = atoi(word())};
            t.data[0] = atoi(word());
            r = net_mdns_txt(0, &t);
        } else if (!strcmp(c, "txt")) {
            mdns_txt_t t = {0};
            int slot = atoi(word());
            texts(&t);
            r = net_mdns_txt(slot, &t);
        } else if (!strcmp(c, "remove"))
            net_mdns_remove(atoi(word()));
        else if (!strcmp(c, "goodbye"))
            net_mdns_goodbye();
        else if (!strcmp(c, "name"))
            printf("name %s\n", net_mdns_ready() ? net_mdns_name() : "");
        else if (!strcmp(c, "resolve"))
            stack_resolve(word());  // prints "found <name> <address or ->" when it knows
        printf("ok %d\n", r);
        fflush(stdout);
    }
}
