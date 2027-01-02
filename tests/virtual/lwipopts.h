// lwIP as the TCP of the PC behind the access point of virtual boards, see gateway.c. Without Ethernet and UDP, network.py does those
#pragma once
#include "../tcpip/pc/lwipopts.h"
#undef MEMP_NUM_TCP_PCB
#define MEMP_NUM_TCP_PCB          1000
#define MEMP_NUM_TCP_PCB_LISTEN   1000
#undef TCP_LISTEN_BACKLOG
#define TCP_LISTEN_BACKLOG        0     // that of the PC's own sockets counts
#undef MEMP_NUM_TCP_SEG
#define MEMP_NUM_TCP_SEG          20000
#undef MEMP_NUM_PBUF
#define MEMP_NUM_PBUF             20000
#undef MEM_SIZE
#define MEM_SIZE                  64000000
#define LWIP_ARP                  0
#define LWIP_UDP                  0
#define LWIP_ICMP                 0
#define LWIP_TCP_RTO_TIME         1000  // ms, as a Mac
#define TCP_TMR_INTERVAL          100   // so an acknowledgement waits 100 ms at most, as with a Mac
#define TCP_MSL                   15000UL
