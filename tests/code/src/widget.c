/* widget.c -- C fixture */
#include <stdio.h>
#define WIDGET_MAX 64
#define WIDGET_SQUARE(x) ((x) * (x))

typedef struct widget_s {
    int id;
    char name[WIDGET_MAX];
} widget_t;

typedef int (*widget_cb)(widget_t *w);

enum widget_kind { WK_PLAIN, WK_FANCY };

static const int kWidgetLimit = 16;

/* creates a widget; returns NULL when the table is full */
widget_t *widget_create(int id, const char *name)
{
    static widget_t table[WIDGET_MAX];
    if (id < 0 || id >= WIDGET_MAX)
        return NULL;
    table[id].id = id;
    snprintf(table[id].name, sizeof table[id].name, "%s", name);
    return &table[id];
}

int widget_destroy(widget_t *w)
{
    if (!w) return -1;
    w->id = -1;
    return 0;
}
