#ifndef NETOS_PARSER_THREAD_CTX_H
#define NETOS_PARSER_THREAD_CTX_H

#include <stdbool.h>
#include <pthread.h>
#include "buffer_pool.h"
#include "raw_socket.h"
#include "packet_parser.h"
#include "ring.h"
#include "arp.h"
#include "macsec.h"

typedef struct netos_protocol_context {
    netos_packet_data_t       parsed_data;
} netos_protocol_context_t;

typedef struct netos_parser_thread {
    bool                        term_signalled;
    void                        *netos_config;
    char                        *ifname;
    netos_raw_socket_ctx_t      *__counted_by(1) raw;
    pthread_t                   tid;
    pthread_mutex_t             parse_q_lock;
    pthread_cond_t              parse_q_cond;
    // receive buffer pool
    netos_buffer_pool_t         *__counted_by(1) rx_pool;
    netos_ring_t                parse_ring;
    netos_protocol_context_t    protocol_ctx;
} netos_parser_thread_t;

#define NETOS_GET_STATS_PTR(__parser) ((((netos_parser_thread_t *)(__parser->this_thread))->raw)->stats_ctx)

#define NETOS_TO_ARP_CTX(__this_ptr) (&(((netos_parser_thread_t *)__this_ptr)->protocol_ctx.arp))

#endif
