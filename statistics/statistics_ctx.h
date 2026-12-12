#ifndef NETOS_STATISTICS_CTX_H
#define NETOS_STATISTICS_CTX_H

#include <pthread.h>
#include "netos_status.h"
#include "statistics.h"

/**
 * @brief - Defines statistics context.
 */
typedef struct {
    netos_statistics_t  *stat_head;
} netos_statistics_context_t;

netos_status_t netos_statistics_init(void);

void netos_statistics_deinit(void);

void *netos_statistics_add(const char *ifname);

void netos_statistics_inc_dropped_no_bufs(void *stat_ptr);

void netos_statistics_inc_rx(void *stat_ptr);

void netos_statistics_inc_rx_errors(void *stat_ptr);

void netos_statistics_inc_tx(void *stat_ptr);

void netos_statistics_inc_sp_tx(void *stat_ptr);

void netos_statistics_inc_rr_tx(void *stat_ptr);

void netos_statistics_inc_pfifo_tx(void *stat_ptr);

void netos_statistics_inc_bfifo_tx(void *stat_ptr);

void netos_statistics_inc_pfifo_fast_tx(void *stat_ptr);

void netos_statistics_inc_arp_ingress(void *stats_ptr);

void netos_statistics_buffer_stat_inc_arp_oom(void *stats_ptr);

void netos_statistics_inc_arp_tx(void *stat_ptr);

void netos_statistics_inc_ipv4_ingress(void *stats_ptr);

void netos_statistics_inc_arp_unmatched_mac(void *stat_ptr);

void netos_statistics_inc_ipv6_ingress(void *stats_ptr);

void netos_statistics_inc_arp_rx(void);

void netos_statistics_inc_n_arp_fail(void);

void netos_statistics_inc_icmp_ingress(void *stats_ptr);

void netos_statistics_inc_n_icmp_rx_dec_errors(void *stats_ptr);

void netos_statistics_inc_icmp6_checksum_fail(void *stats_ptr);

void netos_statistics_inc_tcp_ingress(void *stats_ptr);

void netos_statistics_inc_udp_ingress(void *stats_ptr);

void netos_statistics_inc_icmp6_ingress(void *stats_ptr);

void netos_statistics_inc_icmp_egress(void *stats_ptr);

void netos_statistics_inc_n_icmp_tx(void);

void netos_statistics_inc_n_icmp_rx(void);

uint32_t netos_statistics_get_ingress_stats(uint8_t *buf, uint32_t buf_len);

uint32_t netos_statistics_get_egress_stats(uint8_t *buf, uint32_t buf_len);

#endif

