#ifndef NETOS_SWITCHING_ATU_H
#define NETOS_SWITCHING_ATU_H

#include <stdint.h>
#include <pthread.h>
#include "netos_config.h"
#include "common.h"
#include "protocol_const.h"
#include "hash_tables.h"
#include "netos_status.h"

/**
 * @brief - VLAN Mode.
 */
typedef enum {
    NETOS_ATU_VLAN_MODE_NONE = 0,
    NETOS_ATU_VLAN_MODE_PERMISSIVE,
    NETOS_ATU_VLAN_MODE_ENFORCED,
} netos_atu_vlan_mode_t;

/**
 * @brief - Lookup structure.
 */
typedef struct {
    uint8_t                 search_mac[NETOS_MACADDR_LEN];
    netos_atu_vlan_mode_t   vlan_mode;
    uint16_t                matching_vlan;
} netos_atu_lookup_t;

/**
 * @brief - Defines ATU entry.
 */
typedef struct {
    uint8_t                 mac[NETOS_MACADDR_LEN];
    void                    *if_ptr;
    netos_atu_vlan_mode_t   vlan_mode;
    uint16_t                vlan_id;
} netos_atu_entry_t;

/**
 * @brief - Defines ATU context.
 */
typedef struct {
    pthread_mutex_t     lock;
    netos_hash_table_t  *atu_list;
} netos_atu_context_t;

/**
 * @brief - Initialize ATU.
 *
 * @param [in] config - configuration.
 */
void netos_swt_atu_init(netos_config_t *config);

/**
 * @brief - Add an ATU entry.
 *
 * @param [in] mac - mac address of the ingress frame.
 * @param [in] if_ptr - interface pointer.
 * @param [in] vlan_mode - VLAN mode.
 * @param [in] vlan_id - VLAN ID.
 *
 * @return NETOS_STATUS_SUCCESS on success and error code on failure.
 */
netos_status_t netos_swt_atu_entry_add(uint8_t *mac,
                                       void *if_ptr,
                                       netos_atu_vlan_mode_t vlan_mode,
                                       uint16_t vlan_id);

/**
 * @brief - Get the egress interface pointer.
 *
 * @param [in] mac - mac address to lookup.
 * @param [in] vlan_id - VLAN ID to lookup.
 *
 * @return valid interface pointer on success and NULL on error.
 */
void *netos_swt_atu_get_egress_if(uint8_t *mac, uint16_t vlan_id);

/**
 * @brief - Deinitialize ATU.
 */
void netos_swt_atu_deinit(void);

#endif

