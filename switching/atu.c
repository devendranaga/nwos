#include <stdio.h>
#include <stdlib.h>
#include "netos_config.h"
#include "netos_status.h"
#include "atu.h"

static netos_atu_context_t *ctx;

static uint32_t netos_swt_atu_hash(void *key)
{
    return 0;
}

static bool netos_swt_atu_cmp(void *key1, void *key2)
{
    return memcmp(key1, key2, NETOS_MACADDR_LEN) == 0;
}

void netos_swt_atu_init(netos_config_t *config)
{
    ctx = calloc(1, sizeof(netos_atu_context_t));
    if (!ctx) {
        return;
    }

    ctx->atu_list = netos_hash_table_init(32, netos_swt_atu_hash, netos_swt_atu_cmp);
    if (!ctx->atu_list) {
        goto err;
    }

    pthread_mutex_init(&ctx->lock, NULL);
    return;

err:
    if (ctx) {
        free(ctx);
    }
}

netos_status_t netos_swt_atu_entry_add(uint8_t *mac,
                                       void *if_ptr,
                                       netos_atu_vlan_mode_t vlan_mode,
                                       uint16_t vlan_id)
{
    netos_atu_entry_t *entry;

    entry = netos_hash_item_find(ctx->atu_list, mac);
    if (entry) {
        return NETOS_STATUS_ATU_ENTRY_EXISTS;
    }
    entry = calloc(1, sizeof(netos_atu_entry_t));
    if (!entry) {
        return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
    }

    memcpy(entry->mac, mac, NETOS_MACADDR_LEN);
    entry->if_ptr = if_ptr;
    entry->vlan_mode = vlan_mode;
    entry->vlan_id = vlan_id;

    return netos_hash_item_add(ctx->atu_list, entry->mac, entry);
}

static netos_atu_entry_t *netos_swt_atu_lookup(uint8_t *mac, uint16_t vlan_id)
{
    return NULL;
}

void *netos_swt_atu_get_egress_if(uint8_t *mac, uint16_t vlan_id)
{
    netos_atu_entry_t *entry;

    entry = netos_swt_atu_lookup(mac, vlan_id);
    if (!entry) {
        return NULL;
    }

    if (entry->vlan_mode == NETOS_ATU_VLAN_MODE_ENFORCED) {
        if (entry->vlan_id == vlan_id) {
            return entry;
        }
        return NULL;
    }

    return entry;
}

