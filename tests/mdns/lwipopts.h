// The options of the chip, for a PC with 64-bit pointers
#include <sys/types.h>  // ssize_t
#include "../../modules/net/chip/lwipopts.h"
#undef MEM_ALIGNMENT
#define MEM_ALIGNMENT 8
#undef MEM_SIZE
#define MEM_SIZE 32000
