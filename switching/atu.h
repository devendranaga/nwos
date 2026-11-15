#ifndef NETOS_SWITCHING_ATU_H
#define NETOS_SWITCHING_ATU_H

#include <stdint.h>
#include <pthread.h>
#include "netos_config.h"
#include "common.h"
#include "protocol_const.h"
#include "hash_tables.h"
#include "netos_status.h"

typedef enum {
    NETOS_ATU_VLAN_MODE_NONE = 0,
    NETOS_ATU_VLAN_MODE_PERMISSIVE,
    NETOS_ATU_VLAN_MODE_ENFORCED,
} netos_atu_vlan_mode_t;

typedef struct {
    uint8_t                 search_mac[NETOS_MACADDR_LEN];
    netos_atu_vlan_mode_t   vlan_mode;
    uint16_t                matching_vlan;
} netos_atu_lookup_t;

typedef struct {
    uint8_t                 mac[NETOS_MACADDR_LEN];
    void                    *if_ptr;
    netos_atu_vlan_mode_t   vlan_mode;
    uint16_t                vlan_id;
} netos_atu_entry_t;

typedef struct {
    pthread_mutex_t     lock;
    netos_hash_table_t  *atu_list;
} netos_atu_context_t;

void netos_swt_atu_init(netos_config_t *config);

netos_status_t netos_swt_atu_entry_add(uint8_t *mac, void *if_ptr, netos_atu_vlan_mode_t vlan_mode, uint16_t vlan_id);

void *netos_swt_atu_get_egress_if(uint8_t *mac, uint16_t vlan_id);

void netos_swt_atu_deinit();

#endif

