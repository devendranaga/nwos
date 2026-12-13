#ifndef NETOS_PROTOCOLS_H
#define NETOS_PROTOCOLS_H

/**
 * @brief - Defines the protocol list.
 */
typedef enum {
    NETOS_PROTOCOL_ICMP     = 1,
    NETOS_PROTOCOL_IPIP     = 4,
    NETOS_PROTOCOL_TCP      = 6,
    NETOS_PROTOCOL_UDP      = 17,
    NETOS_PROTOCOL_IPV6     = 41,
    NETOS_PROTOCOL_ICMP6    = 58,
} netos_protocol_t;

#endif

