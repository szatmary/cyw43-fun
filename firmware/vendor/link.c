// SPDX-License-Identifier: MIT
// Between net.c and the vendor firmware of the chip: Ethernet frames in both directions.
#include "../lwip/net.h"
#include "firmware.h"

// The network belongs to this program. Only what is no IP goes on to the Pico: events of the firmware and keys.
bool cyw_wifi_on_packet(const uint8_t *frame, uint32_t bytes) {
    return net_frame(frame, bytes, cyw_wifi_interface());
}

// Like cyw_wifi_send_packet(), but collects the parts of the packet
err_t link_out(struct netif *n, struct pbuf *p) {
    uint32_t was = cyw_lock();
    uint32_t *wl = FW_WL, interface = fw_interface(wl[2], n->num);
    fw_packet_t *to = interface ? fw_packet_new(((uint32_t *)wl[1])[5], p->tot_len) : NULL;
    cyw_unlock(was);
    if (!to) {
        health.no_send++;
        return ERR_MEM;  // lwIP sends it again later
    }
    pbuf_copy_partial(p, to->data, p->tot_len, 0);
    was = cyw_lock();
    int e = fw_packet_send(wl[2], to, interface);
    cyw_unlock(was);
    if (e)
        health.no_send++;
    else
        health.frames_out++;
    return e ? ERR_MEM : ERR_OK;
}
