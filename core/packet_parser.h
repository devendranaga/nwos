#ifndef NETOS_PACKET_PARSER_H
#define NETOS_PACKET_PARSER_H

#include "raw_socket.h"
#include "eth.h"
#include "arp_hdr.h"
#include "vlan.h"
#include "macsec_hdr.h"
#include "ipv4_hdr.h"
#include "ipv6_hdr.h"
#include "udp_hdr.h"
#include "tcp_hdr.h"
#include "icmp_hdr.h"
#include "icmp6_hdr.h"
#include "protocols.h"

#define NETOS_MAX_VLAN_TUNNELS 12

/**
 * @brief - Contains full packet contents after parsing.
 */
typedef struct netos_packet_data {
    char                    *ifname;
    void                    *this_thread;
    void                    *netos_config;
    netos_raw_socket_ctx_t  *raw;
    netos_eth_hdr_t         eh;
    netos_arp_hdr_t         arp_hdr;
    uint16_t                ethertype;
    netos_vlan_hdr_t        vlan_hdr[NETOS_MAX_VLAN_TUNNELS];
    uint32_t                n_vlans;
    netos_macsec_hdr_t      macsec_hdr;
    bool                    has_l2_protocol;

#define NETOS_IS_IPV4_FRAME(__pkt_parser) ((__pkt_parser)->ethertype == NETOS_ETHERTYPE_IPV4)
#define NETOS_IS_IPV6_FRAME(__pkt_parser) ((__pkt_parser)->ethertype == NETOS_ETHERTYPE_IPV6)
#define NETOS_IS_TCP_PROTOCOL(__pkt_parser) ((__pkt_parser)->protocol == NETOS_PROTOCOL_TCP)
#define NETOS_IS_UDP_PROTOCOL(__pkt_parser) ((__pkt_parser)->protocol == NETOS_PROTOCOL_UDP)
    union {
        netos_ipv4_hdr_t    ipv4_hdr;
        netos_ipv6_hdr_t    ipv6_hdr;
    } l3;

    uint8_t                 protocol;

    union {
        netos_tcp_hdr_t     tcp_hdr;
        netos_udp_hdr_t     udp_hdr;
        netos_icmp_hdr_t    icmp_hdr;
        netos_icmp6_hdr_t   icmp6_hdr;
    } l4;
} netos_packet_data_t;

/**
 * @brief - Parse frame.
 *
 * @param [inout] pkt_buf - packet buffer.
 * @param [inout] parsed_data - parsed data.
 *
 * #return returns NETOS_STATUS_SUCCESS on success and error code on failure.
 */
netos_status_t netos_parse_frame(pkt_buffer_t *pkt_buf,
                                 netos_packet_data_t *parsed_data);

/**
 * @brief - Initialize parsed frame structure.
 *
 * @param [in] parsed_data - parsed frame data.
 */
static inline void netos_parsed_frame_init(netos_packet_data_t *parsed_data)
{
    memset(parsed_data, 0, sizeof(netos_packet_data_t));
}

#endif
