// So that tls_work.h can be read without BearSSL
#pragma once
#include <stddef.h>
#include <stdint.h>
typedef struct tls_peer tls_peer_t;
typedef int br_ssl_client_context, br_ssl_engine_context;
