#ifndef NETOS_PROTOCOLS_CHECKSUM_L4_H
#define NETOS_PROTOCOLS_CHECKSUM_L4_H

#include <stdint.h>
#include "netos_status.h"
#include "pkt_buffer.h"
#include "packet_parser.h"

netos_status_t netos_do_checksum_l4(uint16_t start_off,
                                    uint16_t remaining_len,
                                    netos_packet_data_t *parsed_data,
                                    pkt_buffer_t *pkt_buf);

uint16_t netos_generate_checksum_l4_icmp6(uint16_t start_off,
                                          uint16_t remaining_len,
                                          pkt_buffer_t *pkt_buf,
                                          uint8_t *src_ipaddr,
                                          uint8_t *dst_ipaddr);

#endif

