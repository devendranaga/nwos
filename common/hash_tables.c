#include <stdio.h>
#include <stdlib.h>
#include "netos_status.h"
#include "hash_tables.h"

netos_hash_table_t *netos_hash_table_init(uint32_t n_items, hash_fn hash, cmp_fn cmp)
{
    netos_hash_table_t *hash_table;

    if (!n_items || !hash || !cmp) {
        return NULL;
    }

    hash_table = calloc(1, sizeof(netos_hash_table_t));
    if (!hash_table) {
        return NULL;
    }

    hash_table->n_items = n_items;
    hash_table->hash    = hash;
    hash_table->cmp     = cmp;

    hash_table->items = calloc(n_items, sizeof(netos_hash_item_t *));
    if (!hash_table->items) {
        goto err;
    }

    for (uint32_t i = 0; i < n_items; i ++) {
        hash_table->items[i] = NULL;
    }

    return hash_table;

err:
    if (hash_table) {
        if (hash_table->items) {
            free(hash_table->items);
        }
        free(hash_table);
    }

    return NULL;
}

netos_status_t netos_hash_item_add(netos_hash_table_t *hash_table, void *key, void *val)
{
    netos_hash_item_t *entry;
    netos_hash_item_t *item;
    netos_hash_item_t *prev;
    uint32_t index;

    if (!hash_table || !key || !val) {
        return NETOS_STATUS_HASH_TABLE_INVAL_INPUT;
    }

    index = hash_table->hash(key) % hash_table->n_items;
    item = hash_table->items[index];

    entry = calloc(1, sizeof(netos_hash_item_t));
    if (!entry) {
        return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
    }

    entry->key = key;
    entry->val = val;

#if defined(__GNUC__) && !defined(__clang__) && (__GNUC__ >= 10)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wanalyzer-malloc-leak"
#endif
// ownership stays in hash_table->items[index]
    if (!hash_table->items[index]) {
        hash_table->items[index] = entry;
#if defined(__GNUC__) && !defined(__clang__) && (__GNUC__ >= 10)
#pragma GCC diagnostic pop
#endif
    } else {
        prev = item;
        while (item) {
            prev = item;
            item = item->next;
        }

        prev->next = entry;
    }

    return NETOS_STATUS_SUCCESS;
}

void netos_hash_item_for_each(netos_hash_table_t *hash_table, void *ctx, for_each_fn for_each)
{
    uint32_t i;

    if (!hash_table || !for_each) {
        return;
    }

    for (i = 0; i < hash_table->n_items; i ++) {
        netos_hash_item_t *item;

        for (item = hash_table->items[i]; item != NULL;) {
            netos_hash_item_t *next = item->next;

            if (for_each(ctx, item->key, item->val)) {
                return;
            }

            item = next;
        }
    }
}

void *netos_hash_item_find(netos_hash_table_t *hash_table, void *key)
{
    netos_hash_item_t *item;
    uint32_t index;

    if (!key) {
        return NULL;
    }

    index = hash_table->hash(key) % hash_table->n_items;
    item = hash_table->items[index];

    if (!item) {
        return NULL;
    }

    if (hash_table->cmp(key, item->key)) {
        return item->val;
    } else {
        while (item) {
            if (hash_table->cmp(key, item->key)) {
                return item->val;
            }

            item = item->next;
        }
    }

    return NULL;
}

void netos_hash_item_del(netos_hash_table_t *hash_table, void *key, del_fn del)
{
    netos_hash_item_t *item;
    uint32_t index;

    if (!hash_table || !key || !del) {
        return;
    }

    index = hash_table->hash(key) % hash_table->n_items;
    item = hash_table->items[index];

    if (!item) {
        return;
    }

    if (hash_table->cmp(key, item->key)) {
        hash_table->items[index] = item->next;
        if (del && del(item->key, item->val)) {
            free(item);
            return;
        }
    } else {
        netos_hash_item_t *entry;

        entry = item;
        item = item->next;

        while (item) {
            if (hash_table->cmp(key, item->key)) {
                entry->next = item->next;
                if (del && del(item->key, item->val)) {
                    free(item);
                    return;
                }
            }
            entry = item;
            item = item->next;
        }
    }
}

void netos_hash_table_deinit(netos_hash_table_t *hash_tbl, del_fn del)
{
    uint32_t i;

    if (!hash_tbl || !del) {
        return;
    }

    for (i = 0; i < hash_tbl->n_items; i ++) {
        netos_hash_item_t *item = hash_tbl->items[i];
        netos_hash_item_t *prev;

        while (item) {
            prev = item;
            del(item->key, item->val);
            item = item->next;
            free(prev);
        }
    }

    if (hash_tbl->items) {
        free(hash_tbl->items);
    }
    free(hash_tbl);
}
