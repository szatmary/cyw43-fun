// What BTstack contains in the chip; explained in its manual. ENABLE_BLE and ENABLE_CLASSIC come from
// ../bluetooth.cmake.
#pragma once
#define HAVE_EMBEDDED_TIME_MS
#define HAVE_ASSERT
void bt_assert(const char *file, int line);
#define btstack_assert(condition) do { if (!(condition)) bt_assert(__FILE_NAME__, __LINE__); } while (0)
#define ENABLE_LE_PERIPHERAL
#define ENABLE_ATT_DELAYED_RESPONSE
#define ENABLE_LE_SECURE_CONNECTIONS
#define ENABLE_MICRO_ECC_FOR_LE_SECURE_CONNECTIONS
#define HAVE_AES128  // in ROM, see port.c
#define HCI_RESET_RESEND_TIMEOUT_MS  1000
#ifdef ENABLE_CLASSIC
#define HCI_ACL_PAYLOAD_SIZE         679  // one 2-DH5 packet; the packet rings hold 4 KB
#else
#define HCI_ACL_PAYLOAD_SIZE         255
#endif
#define HCI_ACL_CHUNK_SIZE_ALIGNMENT 4
// The firmware may only send what fits into its ring
#define ENABLE_HCI_CONTROLLER_TO_HOST_FLOW_CONTROL
#define HCI_HOST_ACL_PACKET_LEN                   HCI_ACL_PAYLOAD_SIZE
#define HCI_HOST_ACL_PACKET_NUM                   3
#define HCI_HOST_SCO_PACKET_LEN                   120
#define HCI_HOST_SCO_PACKET_NUM                   3
#define MAX_NR_CONTROLLER_ACL_BUFFERS             3
#define MAX_NR_CONTROLLER_SCO_PACKETS             3
#define MAX_NR_HCI_CONNECTIONS                    2  // one LE, one classic
#define MAX_NR_L2CAP_CHANNELS                     3
#define MAX_NR_L2CAP_SERVICES                     2  // SDP and RFCOMM
#define MAX_NR_RFCOMM_MULTIPLEXERS                1
#define MAX_NR_RFCOMM_SERVICES                    2
#define MAX_NR_RFCOMM_CHANNELS                    2
#define MAX_NR_SERVICE_RECORD_ITEMS               2
#define MAX_NR_GATT_CLIENTS                       0
#ifndef CYW_BT_DB_BYTES
#define CYW_BT_DB_BYTES 768  // about 60 for each characteristic with a 128-bit UUID
#endif
#define MAX_ATT_DB_SIZE                           CYW_BT_DB_BYTES
#define MAX_NR_SM_LOOKUP_ENTRIES                  3
#define MAX_NR_WHITELIST_ENTRIES                  1
#define MAX_NR_LE_DEVICE_DB_ENTRIES               4
#define NVM_NUM_DEVICE_DB_ENTRIES                 4
#define NVM_NUM_LINK_KEYS                         4
#define NVN_NUM_GATT_SERVER_CCC                   16
