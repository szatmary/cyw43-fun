// lwIP in the Wi-Fi chip
#pragma once
#include "../sockets/clock.h"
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
#define TLS_CLOCK                 1  // SNTP
#else
#define TLS_COPIES                0
#define TLS_CLOCK                 0
#endif
// Headers, and whole packets of UDP and DHCP
#define MEM_SIZE                  (4000 + CYW_NET_SOCKETS * 600 + MDNS_MEMORY + TLS_COPIES)
#define PBUF_POOL_SIZE            CYW_NET_PACKETS
#define PBUF_POOL_BUFSIZE         1536
#define MEMP_NUM_PBUF             (CYW_NET_SOCKETS * 6)  // references to the send rings
#define MEMP_NUM_TCP_PCB          (CYW_NET_SOCKETS + 6)  // also connections in TIME_WAIT
#define MEMP_NUM_TCP_PCB_LISTEN   CYW_NET_SOCKETS
#define MEMP_NUM_UDP_PCB          (CYW_NET_SOCKETS + 2 + MDNS_PCBS + TLS_CLOCK + AP_PCBS)  // DHCP and DNS
#define MEMP_NUM_TCP_SEG          (CYW_NET_SOCKETS * 5)
#define IP_REASSEMBLY             0
#define IP_FRAG                   0
#define LWIP_ICMP                 1
#define LWIP_DHCP                 1
#define DHCP_DOES_ARP_CHECK       0
// lwIP counts the time of a lease in steps of 60 s. One of 60 s was over at the first step and never renewed, so the address
// was gone for a moment, and with it all connections. With steps of 1 s the numbers need 32 bits. After a renewal without an
// answer it waits for half of the time left, at least a minute (RFC 2131, 4.4.5) or 1/16 of a short lease
#define DHCP_COARSE_TIMER_SECS    1
#define DHCP_TIMEOUT_SIZE_T       u32_t
#define DHCP_DEFINE_CUSTOM_TIMEOUTS
#define DHCP_SET_TIMEOUT_FROM_OFFERED_T0_LEASE(result, dhcp)  ((result) = LWIP_MAX((dhcp)->offered_t0_lease, 1))
#define DHCP_SET_TIMEOUT_FROM_OFFERED_T1_RENEW(result, dhcp)  ((result) = LWIP_MAX((dhcp)->offered_t1_renew, 1))
#define DHCP_SET_TIMEOUT_FROM_OFFERED_T2_REBIND(result, dhcp) ((result) = LWIP_MAX((dhcp)->offered_t2_rebind, 1))
#define DHCP_NEXT_TIMEOUT_THRESHOLD LWIP_MAX(LWIP_MIN(dhcp->t0_timeout / 16, 60), 1)
#define DHCP_REQUEST_BACKOFF_SEQUENCE(tries) (((tries) < 6 ? 1 << (tries) : 60) * 1000)  // as in lwIP
#define LWIP_DHCP_DOES_ACD_CHECK  0
#define LWIP_DNS                  1
// One for the program, and two for SNTP, which leaves its request behind when it is started again in another network.
// DNS_MAX_REQUESTS must stay the same number: lwIP 2.2 reads dns_table[] up to it
#define DNS_TABLE_SIZE            3
#define LWIP_DNS_SUPPORT_MDNS_QUERIES 1  // for names with .local
#define DNS_MAX_NAME_LENGTH       CYW_NET_NAME
#define LWIP_NETIF_HOSTNAME       1
#define LWIP_NETIF_STATUS_CALLBACK 1
#define SO_REUSE                  1
#define IP_SOF_BROADCAST          1
#define LWIP_TCP_KEEPALIVE        1
#define TCP_LISTEN_BACKLOG        1
// A segment without an acknowledgement is sent again after 3 or more times 2 * TCP_TMR_INTERVAL. With lwIP's 250 ms
// each lost frame was a pause of more than a second, because the small rings leave no room for a fast retransmission
#define TCP_TMR_INTERVAL          50
#define LWIP_TCP_RTO_TIME         1500  // until the first acknowledgement
#define TCP_SYNMAXRTX             12    // connect() gives up after so many of them: 18 s
#define LWIP_HOOK_FILENAME        "lwip_hooks.h"
#define LWIP_HOOK_TCP_INPACKET_PCB(pcb, header, ...) net_segment(pcb, header)
#define TCP_MSS                   CYW_NET_MSS
#define TCP_WND                   (CYW_NET_RX_BYTES / CYW_NET_MSS * CYW_NET_MSS)  // always fits into the ring
#define TCP_SND_BUF               CYW_NET_TX_BYTES
#define TCP_SND_QUEUELEN          (2 * TCP_SND_BUF / TCP_MSS + 3)  // 8 for 4096 bytes
#if MEMP_NUM_TCP_SEG < TCP_SND_QUEUELEN  // one socket alone must be able to fill its send ring
#undef MEMP_NUM_TCP_SEG
#undef MEMP_NUM_PBUF
#define MEMP_NUM_TCP_SEG          TCP_SND_QUEUELEN
#define MEMP_NUM_PBUF             (TCP_SND_QUEUELEN + CYW_NET_SOCKETS)
#endif
#define TCP_OOSEQ_MAX_PBUFS       4
#define MEMP_NUM_SYS_TIMEOUT      (LWIP_NUM_SYS_TIMEOUT_INTERNAL + MDNS_TIMEOUTS + 2 * TLS_CLOCK + AP_TIMERS + REKEY_TIMERS)
#if CYW_NET_MDNS
#define LWIP_IGMP                 1
#define MDNS_TIMEOUTS             3
#define MDNS_PCBS                 1
#define MDNS_MEMORY               1300  // a packet
#else
#define MDNS_TIMEOUTS             0
#define MDNS_PCBS                 0
#define MDNS_MEMORY               0
#endif
#if CYW_NET_AP
#define LWIP_HOOK_IP4_ROUTE_SRC   net_route
#define AP_TIMERS                 1
#define AP_PCBS                   2  // its DHCP and DNS servers
#else
#define AP_TIMERS                 0
#define AP_PCBS                   0
#endif
#if CYW_NET_REKEY
#define REKEY_TIMERS              1
#else
#define REKEY_TIMERS              0
#endif
#define SNTP_SERVER_DNS           1
#define SNTP_STARTUP_DELAY        0
#define SNTP_RETRY_TIMEOUT        2000  // doubles with each try
#define SNTP_RETRY_TIMEOUT_MAX    120000
#define SNTP_RECV_TIMEOUT         2000
#define SNTP_CHECK_RESPONSE       2
// Random, so that nobody who does not see the question can answer it
#define SNTP_GET_SYSTEM_TIME_NTP(s, f) ((s) = net_random(), (f) = net_random())
#define SNTP_SET_SYSTEM_TIME(s)   clock_set(s)
