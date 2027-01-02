/* truthbench: linked list, hash table, ring buffer (Apache-2.0, Sopitive / ReverseMe). */
#include <stdlib.h>
#include <string.h>
#include "tb.h"

void tb_list_init(tb_list *l)
{
    l->head = l->tail = NULL;
    l->count = 0;
}

tb_node *tb_list_push(tb_list *l, int key, double w, const char *name)
{
    tb_node *n = (tb_node *)calloc(1, sizeof *n);
    if (!n) return NULL;
    n->key = key;
    n->weight = w;
    if (name) {
        strncpy(n->name, name, sizeof n->name - 1);
    }
    n->prev = l->tail;
    if (l->tail) l->tail->next = n;
    else l->head = n;
    l->tail = n;
    l->count++;
    return n;
}

tb_node *tb_list_find(const tb_list *l, int key)
{
    for (tb_node *n = l->head; n; n = n->next)
        if (n->key == key)
            return n;
    return NULL;
}

int tb_list_remove(tb_list *l, int key)
{
    tb_node *n = tb_list_find(l, key);
    if (!n) return 0;
    if (n->prev) n->prev->next = n->next;
    else l->head = n->next;
    if (n->next) n->next->prev = n->prev;
    else l->tail = n->prev;
    free(n);
    l->count--;
    return 1;
}

void tb_list_foreach(tb_list *l, tb_visit_fn fn, void *ctx)
{
    tb_node *n = l->head;
    while (n) {
        tb_node *next = n->next;
        fn(n, ctx);
        n = next;
    }
}

void tb_list_free(tb_list *l)
{
    tb_node *n = l->head;
    while (n) {
        tb_node *next = n->next;
        free(n);
        n = next;
    }
    tb_list_init(l);
}

void tb_list_reverse(tb_list *l)
{
    tb_node *n = l->head;
    l->tail = n;
    tb_node *prev = NULL;
    while (n) {
        tb_node *next = n->next;
        n->next = prev;
        n->prev = next;
        prev = n;
        n = next;
    }
    l->head = prev;
}

double tb_list_total_weight(const tb_list *l)
{
    double s = 0.0;
    for (const tb_node *n = l->head; n; n = n->next)
        if (n->weight > 0.0)
            s += n->weight;
    return s;
}

uint32_t tb_hash_str(const char *s)
{
    uint32_t h = 5381;
    int c;
    while ((c = (unsigned char)*s++) != 0)
        h = ((h << 5) + h) ^ (uint32_t)c;
    return h;
}

int tb_hash_init(tb_hash *h, size_t cap)
{
    size_t c = 8;
    while (c < cap) c <<= 1;
    h->slots = (tb_hash_entry *)calloc(c, sizeof(tb_hash_entry));
    h->cap = h->slots ? c : 0;
    h->len = 0;
    return h->slots != NULL;
}

static int hash_grow(tb_hash *h)
{
    tb_hash nh;
    if (!tb_hash_init(&nh, h->cap * 2)) return 0;
    for (size_t i = 0; i < h->cap; i++)
        if (h->slots[i].used == 1)
            tb_hash_put(&nh, h->slots[i].key, h->slots[i].value);
    free(h->slots);
    *h = nh;
    return 1;
}

int tb_hash_put(tb_hash *h, const char *key, int value)
{
    if ((h->len + 1) * 4 > h->cap * 3 && !hash_grow(h))
        return -1;
    size_t mask = h->cap - 1, i = tb_hash_str(key) & mask;
    for (;;) {
        tb_hash_entry *e = &h->slots[i];
        if (e->used != 1) {
            e->key = key; e->value = value; e->used = 1;
            h->len++;
            return 1;
        }
        if (strcmp(e->key, key) == 0) {
            e->value = value;
            return 0;
        }
        i = (i + 1) & mask;
    }
}

int tb_hash_get(const tb_hash *h, const char *key, int *out)
{
    if (h->cap == 0) return 0;
    size_t mask = h->cap - 1, i = tb_hash_str(key) & mask;
    for (size_t probes = 0; probes < h->cap; probes++) {
        const tb_hash_entry *e = &h->slots[i];
        if (e->used == 0) return 0;
        if (e->used == 1 && strcmp(e->key, key) == 0) {
            if (out) *out = e->value;
            return 1;
        }
        i = (i + 1) & mask;
    }
    return 0;
}

int tb_hash_del(tb_hash *h, const char *key)
{
    if (h->cap == 0) return 0;
    size_t mask = h->cap - 1, i = tb_hash_str(key) & mask;
    while (h->slots[i].used != 0) {
        if (h->slots[i].used == 1 && strcmp(h->slots[i].key, key) == 0) {
            h->slots[i].used = 2;   /* tombstone */
            h->len--;
            return 1;
        }
        i = (i + 1) & mask;
    }
    return 0;
}

void tb_hash_free(tb_hash *h)
{
    free(h->slots);
    h->slots = NULL;
    h->cap = h->len = 0;
}

int tb_ring_push(int *buf, int cap, int *head, int *count, int v)
{
    if (*count == cap) return 0;
    buf[(*head + *count) % cap] = v;
    (*count)++;
    return 1;
}

int tb_ring_pop(int *buf, int cap, int *head, int *count, int *out)
{
    if (*count == 0) return 0;
    *out = buf[*head];
    *head = (*head + 1) % cap;
    (*count)--;
    return 1;
}
