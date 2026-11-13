#ifndef NETOS_STATISTICS_H
#define NETOS_STATISTICS_H

#include <stdatomic.h>
#include <stdint.h>

typedef struct netos_statistics_ingress {
    _Atomic uint64_t n_dropped_no_bufs;
    _Atomic uint64_t n_rx;
    _Atomic uint64_t n_errors;
    _Atomic uint64_t n_arp_rx;
    _Atomic uint64_t n_arp_unmatched_mac_;
    _Atomic uint64_t n_ipv4_rx;
    _Atomic uint64_t n_ipv6_rx;
    _Atomic uint64_t n_icmp_rx;
    _Atomic uint64_t n_icmp_rx_decode_errors;
    _Atomic uint64_t n_tcp_rx;
    _Atomic uint64_t n_udp_rx;
    _Atomic uint64_t n_icmp6_rx;
    _Atomic uint64_t n_icmp6_checksum_fail;
    _Atomic uint64_t n_parse_failed;
} netos_statistics_ingress_t;

typedef struct netos_statistics_egress_arp_stats {
    _Atomic uint64_t n_arp_tx;
} netos_statistics_egress_arp_stats_t;

typedef struct netos_statistics_egress {
    _Atomic uint64_t n_tx;
    _Atomic uint64_t n_sp_tx;
    _Atomic uint64_t n_rr_tx;
    _Atomic uint64_t n_pfifo_tx;
    _Atomic uint64_t n_bfifo_tx;
    _Atomic uint64_t n_pfifo_fast_tx;
    _Atomic uint64_t n_icmp_tx;
    netos_statistics_egress_arp_stats_t arp_stats;
} netos_statistics_egress_t;

typedef struct netos_statistics_buffer_stats {
    _Atomic uint64_t pool_oom_arp;
} netos_statistics_buffer_stats_t;

/**
 * @brief - Contains the statistics structure.
 */
typedef struct netos_statistics {
    char                            *ifname;
    netos_statistics_ingress_t      ingress;
    netos_statistics_egress_t       egress;
    netos_statistics_buffer_stats_t buffers;

    struct netos_statistics         *next;
} netos_statistics_t;

typedef struct netos_arp_statistics {
    _Atomic uint64_t n_arp_rx;
    _Atomic uint64_t n_arp_fail;
} netos_arp_statistics_t;

typedef struct netos_icmp_statistics {
    _Atomic uint64_t n_icmp_tx;
    _Atomic uint64_t n_icmp_rx;
} netos_icmp_statistics_t;

typedef struct netos_global_statistics {
    netos_arp_statistics_t      arp;
    netos_icmp_statistics_t     icmp;
} netos_global_statistics_t;

#endif

