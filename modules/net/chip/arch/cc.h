// The compiler and the platform for lwIP in the chip
#pragma once
#include <stddef.h>
#include <stdint.h>
#define BYTE_ORDER                LITTLE_ENDIAN
#define LWIP_NO_CTYPE_H           1
#define LWIP_NO_UNISTD_H          1
#define LWIP_NO_INTTYPES_H        1
#define X8_F                      "02x"
#define U16_F                     "u"
#define U32_F                     "u"
#define S16_F                     "d"
#define S32_F                     "d"
#define X16_F                     "x"
#define X32_F                     "x"
#define SZT_F                     "u"
#define LWIP_CHKSUM_ALGORITHM     3
#define LWIP_PLATFORM_DIAG(x)     do {} while (0)
// No text in the chip. After the call comes something, so that the return address is in the caller
#define LWIP_PLATFORM_ASSERT(x)   do { net_assert(); __asm volatile(""); } while (0)
#define LWIP_RAND()               net_random()
#define LWIP_HOOK_TCP_ISN(a, b, c, d) net_isn(ip_2_ip4(a)->addr, b, ip_2_ip4(c)->addr, d)
void net_assert(void);
uint32_t net_random(void);
uint32_t net_isn(uint32_t from, uint32_t from_port, uint32_t to, uint32_t to_port);
// Packets are stored in an interrupt, so pbufs are allocated there too
typedef uint32_t sys_prot_t;
