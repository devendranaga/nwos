#ifndef NETOS_EVENT_INFO_H
#define NETOS_EVENT_INFO_H

#include <stdbool.h>

/**
 * @brief - Defines Event Type.
 */
typedef enum {
    NETOS_EVENT_TYPE_ALLOW,
    NETOS_EVENT_TYPE_DENY,
    NETOS_EVENT_TYPE_INVAL,
} netos_event_type_t;

/**
 * @brief - Defines Event Description.
 */
typedef enum {
    // Ethernet related events
    NETOS_EVENT_DESC_ETH_SHORT_HDR                      = 0x00000001,
    NETOS_EVENT_DESC_ETH_DST_SRC_ARE_SAME               = 0x00000002,

    // ARP related events
    NETOS_EVENT_DESC_ARP_SHORT_HDR                      = 0x00001000,
    NETOS_EVENT_DESC_ARP_INVAL_SENDER_HWADDR,
    NETOS_EVENT_DESC_ARP_INVAL_SENDER_PROTOCOL_ADDR,
    NETOS_EVENT_DESC_ARP_INVAL_ETHER,
    NETOS_EVENT_DESC_ARP_INVAL_PROTOCOL,

    // IPv4 related events
    NETOS_EVENT_DESC_IPV4_SHORT_HDR_LEN                 = 0x00002000,
    NETOS_EVENT_DESC_IPV4_INVAL_VERSION,
    NETOS_EVENT_DESC_IPV4_INVAL_HDR_LEN,
    NETOS_EVENT_DESC_IPV4_TOTAL_LEN_ZERO,
    NETOS_EVENT_DESC_IPV4_RESERVED_BIT_SET,
    NETOS_EVENT_DESC_IPV4_DF_MF_SET,
    NETOS_EVENT_DESC_IPV4_TTL_ZERO,
    NETOS_EVENT_DESC_IPV4_CHECKSUM_FAILED,
    NETOS_EVENT_DESC_IPV4_SRC_DST_IP_SAME,

    // ICMP related events
    NETOS_EVENT_DESC_ICMP_SHORT_ECHO_REQ                = 0x00003000,
    NETOS_EVENT_DESC_ICMP_SHORT_ECHO_REPLY,
    NETOS_EVENT_DESC_ICMP_SHORT_TS_REQ,
    NETOS_EVENT_DESC_ICMP_SHORT_TS_REPLY,
    NETOS_EVENT_DESC_ICMP_TS_REQ_CONTAINS_DATA,
    NETOS_EVENT_DESC_ICMP_TS_REPLY_CONTAINS_DATA,
    NETOS_EVENT_DESC_ICMP_CHECKSUM_VERIFY_FAILED,
    NETOS_EVENT_DESC_ICMP_ECHO_DATA_LEN_INVAL,
    NETOS_EVENT_DESC_ICMP_SHORT_DEST_UNREACH,
    NETOS_EVENT_DESC_ICMP_SHORT_TIME_EXCEEDED,
    NETOS_EVENT_DESC_ICMP_SHORT_SOURCE_QUENCH,
    NETOS_EVENT_DESC_ICMP_ECHO_FROM_BCAST_ADDR,
    NETOS_EVENT_DESC_ICMP_SHORT_REDIRECT,

    // TCP related events
    NETOS_EVENT_DESC_TCP_CHECKSUM_VERIFY_FAILED         = 0x00004000,
    NETOS_EVENT_DESC_TCP_SHORT_HDR_LEN                  = 0x00004001,
    NETOS_EVENT_DESC_TCP_FLAGS_ALL_SET                  = 0x00004002,
    NETOS_EVENT_DESC_TCP_FLAGS_ALL_ZERO                 = 0x00004003,
    NETOS_EVENT_DESC_TCP_FLAGS_SYN_FIN_SET              = 0x00004004,
    NETOS_EVENT_DESC_TCP_FLAGS_SYN_RST_SET              = 0x00004005,
    NETOS_EVENT_DESC_TCP_FLAGS_SYN_PSH_SET              = 0x00004006,
    NETOS_EVENT_DESC_TCP_FLAGS_RST_PSH_SET              = 0x00004007,
    NETOS_EVENT_DESC_TCP_BAD_DATA_OFFSET                = 0x00004008,

    // UDP related events
    NETOS_EVENT_DESC_UDP_CHECKSUM_VERIFY_FAILED         = 0x00005000,
    NETOS_EVENT_DESC_UDP_SHORT_HDR_LEN                  = 0x00005001,
    NETOS_EVENT_DESC_UDP_LEN_ZERO                       = 0x00005002,
    NETOS_EVENT_DESC_UDP_ZERO_CHECKSUM_DENIED_POLICY    = 0x00005003,

    // ICMP6 related events
    NETOS_EVENT_DESC_ICMP6_CHECKSUM_VERIFY_FAILED       = 0x00006000,

    // IPv6 related events
    NETOS_EVENT_DESC_IPV6_SHORT_HDR_LEN                 = 0x00007000,
    NETOS_EVENT_DESC_IPV6_INVAL_VERSION                 = 0x00007001,
    NETOS_EVENT_DESC_IPV6_ZERO_PAYLOAD_LEN              = 0x00007002,
    NETOS_EVENT_DESC_IPV6_ZERO_HOP_LIMIT                = 0x00007003,

    // macsec related events
    NETOS_EVENT_DESC_MACSEC_HDR_LEN_TOO_SHORT           = 0x00008000,
    NETOS_EVENT_DESC_MACSEC_SHORT_SCI_LEN               = 0x00008001,
    NETOS_EVENT_DESC_MACSEC_INVAL_E_C_FLAGS             = 0x00008002,
    NETOS_EVENT_DESC_MACSEC_SHORT_ICV_LEN               = 0x00008003,

    // invalid event description id
    NETOS_EVENT_DESC_INVAL                              = 0xFAFAFAFA,
} netos_event_desc_t;

/**
 * @brief - Defines event info.
 */
typedef struct netos_event_info {
    struct __attribute__ ((__packed__)) {
        netos_event_type_t      type;
        netos_event_desc_t      desc;
        char                    ifname[15];
        uint64_t                sec;
        uint64_t                nsec;
        uint32_t                frame_len;
        uint16_t                ethertype;
        union {
            struct {
                uint32_t        src_addr;
                uint32_t        dst_addr;
            } v4;
            struct {
                uint8_t         src_addr[16];
                uint8_t         dst_addr[16];
            } v6;
        } ip;
        uint8_t                 protocol;
        union {
            struct {
                uint16_t        src_port;
                uint16_t        dst_port;
            } ports;
            struct {
                uint8_t         type;
                uint8_t         code;
            } icmp;
        } l4;
    } s;

    struct netos_event_info *next;
} netos_event_info_t;

/**
 * @brief - Initializes the event type and description.
 *
 * @param [in] __evt_type - Event Type.
 * @param [in] __evt_desc - Event Description.
 */
#define NETOS_EVENT_INIT(__evt_type, __evt_desc) do {\
    __evt_type = NETOS_EVENT_TYPE_INVAL;\
    __evt_desc = NETOS_EVENT_DESC_INVAL;\
} while (0)

/**
 * @brief - Initialize the event info structure.
 *
 * @param [in] __evt_info - initialize the event info structure.
 */
#define NETOS_EVENT_INFO_INIT(__evt_info) do {\
    (__evt_info)->s.type        = NETOS_EVENT_TYPE_INVAL;\
    (__evt_info)->s.desc        = NETOS_EVENT_DESC_INVAL;\
    memset((__evt_info)->s.ifname, 0, sizeof((__evt_info)->ifname));\
    (__evt_info)->s.sec         = 0;\
    (__evt_info)->s.nsec        = 0;\
    (__evt_info)->s.frame_len   = 0;\
    (__evt_info)->s.ethertype   = 0x0;\
    memset((__evt_info)->s.ip.v6.src_addr, 0, 16);\
    memset((__evt_info)->s.ip.v6.dst_addr, 0, 16);\
    (__evt_info)->s.protocol = 0;\
    (__evt_info)->s.l4.ports.src_port = 0;\
    (__evt_info)->s.l4.ports.dst_port = 0;\
} while (0)

/**
 * @brief - Copy source string into destination.
 *
 * @param [in] __dst - destination string.
 * @param [in] __src - source string.
 */
#define NETOS_STRING_COPY(__dst, __src) do {\
    uint32_t __i = 0;\
    for (__i = 0; __src[__i] != '\0'; __i ++) {\
        __dst[__i] = __src[__i];\
    }\
} while (0)

/**
 * @brief - Create an Event info structure.
 *
 * @param [out] __evt_info - Event Info.
 * @param [in] __ifname - interface name.
 * @param [in] __sec - timestamp seconds.
 * @param [in] __nsec - timestamp nanoseconds.
 * @param [in] __evt_type - event type.
 * @param [in] __evt_desc - event description.
 * @param [in] __frame_len - frame length.
 */
#define NETOS_EVENT_INFO_CREATE(__evt_info,\
                                __ifname,\
                                __sec,\
                                __nsec,\
                                __evt_type,\
                                __evt_desc,\
                                __frame_len) do {\
    (__evt_info)->s.type        = __evt_type;\
    (__evt_info)->s.desc        = __evt_desc;\
    (__evt_info)->s.sec         = __sec;\
    (__evt_info)->s.nsec        = __nsec;\
    NETOS_STRING_COPY((__evt_info)->s.ifname, __ifname);\
    (__evt_info)->s.frame_len   = __frame_len;\
} while (0)

/**
 * @brief - Set the IPv4 fields.
 *
 * @param [out] __evt_info - Event Info.
 * @param [in] __src_addr - source ip address.
 * @param [in] __dst_addr - destination ip address.
 */
#define NETOS_EVENT_INFO_SET_IPV4_FIELDS(__evt_info,\
                                         __src_addr,\
                                         __dst_addr) do {\
    (__evt_info)->s.ethertype       = NETOS_ETHERTYPE_IPV4;\
    (__evt_info)->s.ip.v4.src_addr  = __src_addr;\
    (__evt_info)->s.ip.v4.dst_addr  = __dst_addr;\
} while (0)

/**
 * @brief - Set the L4 protocol.
 *
 * @param [out] __evt_info - Event Info.
 * @param [in] __protocol - L4 protocol.
 * @param [in] __src_port - source port.
 * @param [in] __dst_port - destination port.
 */
#define NETOS_EVENT_INFO_SET_PORTS(__evt_info,\
                                   __protocol,\
                                   __src_port,\
                                   __dst_port) do {\
    (__evt_info)->s.protocol            = __protocol;\
    (__evt_info)->s.l4.ports.src_port   = __src_port;\
    (__evt_info)->s.l4.ports.dst_port   = __dst_port;\
} while (0)

/**
 * @brief - Add an event.
 */
#define NETOS_EVENT_INFO_ADD_EVENT(__evt_head, __evt_tail, __evt_info) do {\
    __evt_info->next = NULL;\
    if (!__evt_head) {\
        __evt_head = __evt_info;\
        __evt_tail = __evt_info;\
    } else {\
        (__evt_tail)->next = __evt_info;\
        (__evt_tail) = __evt_info;\
    }\
} while (0)

#endif

