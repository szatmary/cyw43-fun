// lwIP in the Wi-Fi chip
#pragma once
#include "clock.h"
#include "cyw_net_types.h"
#define NO_SYS                    1
#define SYS_LIGHTWEIGHT_PROT      1
#define LWIP_NETCONN              0
#define LWIP_SOCKET               0
#define LWIP_STATS                0
#define LWIP_RAW                  0
#define MEM_ALIGNMENT             4
#ifdef CYW_NET_TLS
#define TLS_COPIES                (CYW_NET_TLS_CONNECTIONS * 3000)  // records on their way
#define PBUF_POOL_SIZE            (4 + CYW_NET_TLS_CONNECTIONS * 4)
#define TLS_CLOCK                 1  // SNTP
#else
#define TLS_COPIES                0
#define PBUF_POOL_SIZE            12
#define TLS_CLOCK                 0
#endif
#define MEM_SIZE                  (4000 + CYW_NET_SOCKETS * 600 + TLS_COPIES)  // headers, and whole packets of UDP and DHCP
#define PBUF_POOL_BUFSIZE         1536
#define MEMP_NUM_PBUF             (CYW_NET_SOCKETS * 6)  // references to the send rings
#define MEMP_NUM_TCP_PCB          (CYW_NET_SOCKETS + 6)  // also connections in TIME_WAIT
#define MEMP_NUM_TCP_PCB_LISTEN   CYW_NET_SOCKETS
#define MEMP_NUM_UDP_PCB          (CYW_NET_SOCKETS + 2 + TLS_CLOCK)  // DHCP and DNS
#define MEMP_NUM_TCP_SEG          (CYW_NET_SOCKETS * 5)
#define IP_REASSEMBLY             0
#define IP_FRAG                   0
#define LWIP_ICMP                 1
#define LWIP_DHCP                 1
#define DHCP_DOES_ARP_CHECK       0
#define LWIP_DHCP_DOES_ACD_CHECK  0
#define LWIP_DNS                  1
#define DNS_TABLE_SIZE            2
#define DNS_MAX_NAME_LENGTH       CYW_NET_NAME
#define LWIP_NETIF_HOSTNAME       1
#define LWIP_NETIF_STATUS_CALLBACK 1
#define SO_REUSE                  1
#define IP_SOF_BROADCAST          1
#define LWIP_TCP_KEEPALIVE        1
#define TCP_LISTEN_BACKLOG        1
#define TCP_MSS                   CYW_NET_MSS
#define TCP_WND                   (CYW_NET_RX_BYTES / CYW_NET_MSS * CYW_NET_MSS)  // always fits into the ring
#define TCP_SND_BUF               CYW_NET_TX_BYTES
#define TCP_SND_QUEUELEN          8
#define TCP_OOSEQ_MAX_PBUFS       4
#define MEMP_NUM_SYS_TIMEOUT      (LWIP_NUM_SYS_TIMEOUT_INTERNAL + 2 * TLS_CLOCK)
#define SNTP_SERVER_DNS           1
#define SNTP_STARTUP_DELAY        0
#define SNTP_RETRY_TIMEOUT        2000  // doubles with each try
#define SNTP_RETRY_TIMEOUT_MAX    120000
#define SNTP_RECV_TIMEOUT         2000
#define SNTP_CHECK_RESPONSE       2
// Random, so that nobody who does not see the question can answer it
#define SNTP_GET_SYSTEM_TIME_NTP(s, f) ((s) = net_random(), (f) = net_random())
#define SNTP_SET_SYSTEM_TIME(s)   clock_set(s)
