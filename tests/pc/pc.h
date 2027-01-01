// SPDX-License-Identifier: MIT
// The standard headers of macOS define names of cyw_net.h as macros. Include this before it.
#pragma once
#include <stdlib.h>
#undef htons
#undef ntohs
#undef htonl
#undef ntohl
