#ifndef NETOS_LIB_HASH_TABLES_H
#define NETOS_LIB_HASH_TABLES_H

#include <stdbool.h>
#include <stdint.h>

#include "netos_status.h"

/**
 * @brief - Defines a hash callback.
 *
 * @param [in] key - supplied key in the hash table.
 *
 * @return hash value.
 */
typedef uint32_t (*hash_fn)(void *key);

/**
 * @brief - Defines a for_each_fn callback.
 *
 * @param [in] ctx - user supplied context ptr.
 * @param [in] key - key from hash item.
 * @param [in] val - val from hash item.
 *
 * @return if user returns true the search immediately stops.
 */
typedef bool     (*for_each_fn)(void *ctx, void *key, void *val);

/**
 * @brief - Defines a del_fn callback.
 *
 * @param [in] key - key form hash item.
 * @param [in] val - val from hash item.
 *
 * @return if user returns true the hash pointer is freed up.
 */
typedef bool     (*del_fn)(void *key, void *val);

/**
 * @brief - Defines a cmp_fn callback.
 *
 * @param [in] key1 - lookup key1 from user.
 * @param [in] key2 - lookup key2 from the del / find calls.
 *
 * @return if user returns true then the further operations are done on this based on the caller.
 */
typedef bool     (*cmp_fn)(void *key1, void *key2);

/**
 * @brief - Describes the hash item.
 */
typedef struct netos_hash_item {
    void *key;
    void *val;
    struct netos_hash_item *next;
} netos_hash_item_t;

/**
 * @brief - Describes the hash table structure that holds a list of buckets.
 */
typedef struct netos_hash_table {
    netos_hash_item_t   **items;
    uint32_t            n_items;
    hash_fn             hash;
    cmp_fn              cmp;
} netos_hash_table_t;

/**
 * @brief - initialize the hash table with fixed buckets, hash function and a compare function.
 *
 * These functions are fixed as they are global to this hash table and changing them leaves
 * the results undefined.
 *
 * @param [in] n_items - number of buckets.
 * @param [in] hash - hash function callback.
 * @param [in] cmp - compare function callback.
 *
 * @return valid hash table pointer on success and NULL on error.
 */
netos_hash_table_t *netos_hash_table_init(uint32_t n_items, hash_fn hash, cmp_fn cmp);

/**
 * @brief - Add an entry to the hash table.
 *
 * @param [in] hash_table - hash table.
 * @param [in] key - hash key where the hash function is called.
 * @param [in] val - value to add in the hash table.
 *
 * @return NETOS_STATUS_SUCCESS on success and error code on failure.
 */
netos_status_t netos_hash_item_add(netos_hash_table_t *hash_table, void *key, void *val);

/**
 * @brief - Iterate over the hash table and call for_each callback.
 *
 * The for_each callback is called upon every iteration. The iterations happen over all the hash entries.
 *
 * If the for_each callback returns true, the function returns immediately.
 *
 * @param [in] hash_table - hash table.
 * @param [in] ctx - user's context passed to for_each.
 * @param [in] for_each - valid for_each of type for_each_fn.
 */
void netos_hash_item_for_each(netos_hash_table_t *hash_table, void *ctx, for_each_fn for_each);

/**
 * @brief - Find the value given the key.
 *
 * @param [inout] hash_table - hash table context.
 * @param [in] key - input key for lookup.
 *
 * @return returns a valid value pointer on success and NULL on error.
 */
void *netos_hash_item_find(netos_hash_table_t *hash_table, void *key);

/**
 * @brief - Delete a hash table entry after a key lookup.
 *
 * Calls delete function if valid.
 *
 * @param [inout] hash_table - hash table context.
 * @param [in] del - delete callback.
 */
void netos_hash_item_del(netos_hash_table_t *hash_table, void *key, del_fn del);

/**
 * @brief - Deinit the hash tables and call del callback to free up keys and values.
 *
 * hash_tbl must be a valid pointer.
 *
 * if delete callback is not set, function will not free anything.
 *
 * @param [inout] hash_tbl - hash table context.
 * @param [in] del - delete callback.
 */
void netos_hash_table_deinit(netos_hash_table_t *hash_tbl, del_fn del);

#endif

