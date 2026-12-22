#include <stdio.h>
#include "netos_status.h"
#include "ndp.h"
#include "packet_parser.h"
#include "netos_config.h"
#include "fnv_hash.h"
#include "netos_log.h"

struct netos_ndp_key {
    uint8_t mac[NETOS_MACADDR_LEN];
};

static uint32_t netos_ndp_hash_fn(void *key)
{
    struct netos_ndp_key *key_ = key;
    uint8_t buf[NETOS_IPV6_ADDR_LEN];

    memcpy(buf, key_->mac, NETOS_MACADDR_LEN);

    return netos_hash_fnv1a(buf, NETOS_MACADDR_LEN);
}

static bool netos_ndp_cmp_fn(void *key1, void *key2)
{
    struct netos_ndp_key *key1_ = key1;
    struct netos_ndp_key *key2_ = key2;

    return (memcmp(key1_->mac, key2_->mac, NETOS_MACADDR_LEN) == 0);
}

static bool netos_ndp_del_fn(void *key, void *val)
{
    return true;
}

void *netos_ndp_init(netos_config_t *config)
{
    netos_ndp_ctx_t *ndp_ctx;

    ndp_ctx = calloc(1, sizeof(netos_ndp_ctx_t));
    if (!ndp_ctx) {
        NETOS_PANIC("NDP: Failed to allocate @ %s %u\n", __func__, __LINE__);
    }

    ndp_ctx->config = config;

    ndp_ctx->ndp_cache = netos_hash_table_init(NETOS_NDP_CACHE_MAX_LEN,
                                               netos_ndp_hash_fn,
                                               netos_ndp_cmp_fn);
    if (!ndp_ctx->ndp_cache) {
        netos_log_error("NDP: Failed to allocate cache\n");
        goto err;
    }

    netos_log_info("NDP initialized\n");

    return ndp_ctx;

err:
    if (ndp_ctx) {
        if (ndp_ctx->ndp_cache) {
            netos_hash_table_deinit(ndp_ctx->ndp_cache, netos_ndp_del_fn);
        }
        free(ndp_ctx);
    }

    return NULL;
}

static bool netos_ndp_ip6addr_match(pkt_buffer_t *pkt_buf,
                                    uint8_t *src_ip6addr)
{
    netos_ctl_ip6addr_t *ip6addr;

    ip6addr = pkt_buf->in_intf->ip6addr_list;
    while (ip6addr) {
        if (memcmp(src_ip6addr,
                   ip6addr->ip6addr, NETOS_IPV6_ADDR_LEN) == 0) {
            return true;
        }
        ip6addr = ip6addr->next;
    }

    return false;
}

static void netos_ndp_process_ns(netos_ndp_ctx_t *ctx,
                                 netos_packet_data_t *pkt_parser,
                                 pkt_buffer_t *pkt_buf)
{
    netos_ndp_ctx_t *ndp_ctx = ctx;
    netos_ndp_entry_t *entry;
    struct netos_ndp_key key;
    uint8_t *src_ip6addr;
    bool ip_match = false;

    // match the ip first if its our, if not drop it
    src_ip6addr = pkt_parser->l4.icmp6_hdr.ns.target_addr;
    ip_match = netos_ndp_ip6addr_match(pkt_buf, src_ip6addr);
    if (ip_match == false) {
        return;
    }

    // setup the key and find the item
    memcpy(key.mac, pkt_parser->eh.src, NETOS_MACADDR_LEN);
    entry = netos_hash_item_find(ndp_ctx->ndp_cache, &key);
    if (!entry) {
        struct netos_ndp_key *key_;

        key_ = calloc(1, sizeof(struct netos_ndp_key));
        if (!key_) {
            return;
        }

        *key_ = key;
        // if no item is present, add it
        entry = calloc(1, sizeof(netos_ndp_entry_t));
        if (!entry) {
            return;
        }

        memcpy(entry->mac, key.mac, NETOS_MACADDR_LEN);
        entry->ip6addr_list = calloc(1, sizeof(netos_ndp_ip6addr_t));
        if (!entry->ip6addr_list) {
            free(entry);
            return;
        }

        NETOS_NDP_IP6ADDR_INIT(entry->ip6addr_list);
        memcpy(entry->ip6addr_list->ip6addr,
               src_ip6addr,
               NETOS_IPV6_ADDR_LEN);

        clock_gettime(CLOCK_REALTIME, &entry->ip6addr_list->last_updated);
        netos_hash_item_add(ndp_ctx->ndp_cache, key_, entry);
    } else {
        netos_ndp_ip6addr_t *ip6addr = entry->ip6addr_list;
        netos_ndp_ip6addr_t *last = NULL;
        netos_ndp_ip6addr_t *item = NULL;

        // on a match, update the ipv6addr timestamp
        while (ip6addr) {
            if (memcmp(ip6addr->ip6addr,
                       src_ip6addr, NETOS_IPV6_ADDR_LEN) == 0) {
                clock_gettime(CLOCK_REALTIME, &ip6addr->last_updated);
                return;
            }

            last = ip6addr;
            ip6addr = ip6addr->next;
        }

        // we are here because none of the ips matched
        // for an input mac
        item = calloc(1, sizeof(netos_ndp_ip6addr_t));
        if (!item) {
            return;
        }

        NETOS_NDP_IP6ADDR_INIT(item);

        // update the new ip address and the timestamp
        memcpy(item->ip6addr, src_ip6addr, NETOS_IPV6_ADDR_LEN);
        clock_gettime(CLOCK_REALTIME, &item->last_updated);
        if (last) {
            last->next = item;
        }
    }
}

void netos_ndp_rx(void *ctx,
                  netos_packet_data_t *pkt_parser,
                  pkt_buffer_t *pkt_buf)
{
    netos_ndp_ctx_t *ndp_ctx = ctx;

    if (pkt_parser->l4.icmp6_hdr.type == NETOS_ICMP6_TYPE_NS) {
        netos_ndp_process_ns(ndp_ctx, pkt_parser, pkt_buf);
    }
}

void netos_ndp_deinit(void *ctx)
{
    netos_ndp_ctx_t *ndp_ctx = ctx;

    if (ndp_ctx) {
        if (ndp_ctx->ndp_cache) {
            netos_hash_table_deinit(ndp_ctx->ndp_cache, netos_ndp_del_fn);
        }
        free(ndp_ctx);
    }
}

