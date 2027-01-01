// SPDX-License-Identifier: MIT
// lwIP includes this where it calls LWIP_HOOK_TCP_INPACKET_PCB, see lwipopts.h
#pragma once
#include "lwip/priv/tcp_priv.h"

bool net_room(void);

// Anything but ERR_OK throws a segment away. A request for a connection that we have no room for is ignored, and the
// other side asks again after about a second. Without this lwIP would accept it first and then reset it.
static inline err_t net_segment(const struct tcp_pcb *p, const struct tcp_hdr *h) {
    return p->state == LISTEN && TCPH_FLAGS(h) & TCP_SYN && !net_room() ? ERR_MEM : ERR_OK;
}
