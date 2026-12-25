#ifndef NETOS_NDP_H
#define NETOS_NDP_H

#include <stdint.h>
#include <string.h>
#include <time.h>
#include <sys/time.h>

#include "protocol_const.h"
#include "hash_tables.h"
#include "netos_config.h"
#include "packet_parser.h"

#define NETOS_NDP_CACHE_MAX_LEN 128
#define NETOS_NDP_IPADDR_LIST_MAX 64

typedef enum {
    NETOS_NDP_STATE_INIT = 1,
    NETOS_NDP_STATE_NS_SENT,
    NETOS_NDP_STATE_RESOLVED,
} netos_ndp_state_t;

typedef struct netos_ndp_ip6addr {
    netos_ndp_state_t   state;
    uint8_t             ip6addr[NETOS_IPV6_ADDR_LEN];
    // when was this entry updated (NA updates this)
    struct timespec     last_updated;

    struct netos_ndp_ip6addr *next;
} netos_ndp_ip6addr_t;

// initialize the ip6addr structure and set the state
#define NETOS_NDP_IP6ADDR_INIT(__ip6addr) do {\
    (__ip6addr)->state = NETOS_NDP_STATE_INIT;\
    memset((__ip6addr)->ip6addr, 0, NETOS_IPV6_ADDR_LEN);\
    memset(&(__ip6addr)->last_updated, 0, sizeof((__ip6addr)->last_updated));\
} while (0);

typedef struct netos_ndp_entry {
    // each mac address could have multiple ipv6 addresses.
    // this is because there can be multiple ipv6 addresses per physical interface.
    // so a hash function based on mac could give multiple addresses.
    uint8_t             mac[NETOS_MACADDR_LEN];
    netos_ndp_ip6addr_t *ip6addr_list;
} netos_ndp_entry_t;

typedef struct {
    netos_config_t      *config;

    // entries of type netos_ndp_entry_t
    netos_hash_table_t  *ndp_cache;
} netos_ndp_ctx_t;

void *netos_ndp_init(netos_config_t *config);

void netos_ndp_rx(void *ctx,
                  netos_packet_data_t *pkt_parser,
                  pkt_buffer_t *pkt_buf);

void netos_ndp_deinit(void *ctx);

#endif

