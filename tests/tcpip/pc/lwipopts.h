// lwIP as the other side with much memory, about like a PC
#pragma once
#include <sys/types.h>  // ssize_t
#define NO_SYS                    1
#define SYS_LIGHTWEIGHT_PROT      1
#define LWIP_NETCONN              0
#define LWIP_SOCKET               0
#define LWIP_STATS                0
#define MEM_ALIGNMENT             8
#define MEM_SIZE                  4000000
#define PBUF_POOL_SIZE            600
#define PBUF_POOL_BUFSIZE         1536
#define MEMP_NUM_PBUF             2000
#define MEMP_NUM_TCP_PCB          64
#define MEMP_NUM_TCP_SEG          2000
#define TCP_MSS                   1460
#define TCP_WND                   (44 * TCP_MSS)
#define TCP_SND_BUF               (44 * TCP_MSS)
#define TCP_SND_QUEUELEN          200
#define LWIP_TCP_SACK_OUT         1
#define TCP_LISTEN_BACKLOG        1
#define LWIP_TCP_KEEPALIVE        1
#define SO_REUSE                  1
#define IP_REASSEMBLY             0
#define IP_FRAG                   0
