#ifndef AAPT2_H
#define AAPT2_H

#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void *a2_malloc(size_t sz);
void *a2_calloc(size_t n, size_t sz);
void *a2_realloc(void *p, size_t sz);
char *a2_strdup(const char *s);
char *a2_strndup(const char *s, size_t n);

typedef struct {
    uint8_t *data;
    int len;
    int cap;
} ABuf;

void abuf_init(ABuf *b);
void abuf_u1(ABuf *b, uint8_t v);
void abuf_u2(ABuf *b, uint16_t v);
void abuf_u4(ABuf *b, uint32_t v);
void abuf_bytes(ABuf *b, const void *p, int n);
void abuf_align4(ABuf *b);
void abuf_patch_u4(ABuf *b, int pos, uint32_t v);

typedef struct {
    char *ns;
    char *name;
    char *value;
} XmlAttr;

typedef struct XmlNode {
    char *name;
    char *text;
    XmlAttr *attrs;
    int nattrs;
    struct XmlNode **children;
    int nchildren;
} XmlNode;

XmlNode *xml_parse(const char *src);
void xml_free(XmlNode *n);
const char *xml_get_attr(XmlNode *n, const char *name);

typedef struct {
    char *key;
    char *val;
} StyleEntry;

typedef struct {
    char *type;     /* "string", "color", "dimen", "layout", "drawable", "id", "style", etc. */
    char *name;
    char *value;    /* string value or APK path */
    char *config;   /* qualifier e.g. "en", "hdpi", "v21", or "" */
    uint8_t *raw_bytes;
    int raw_len;
    bool is_file;
    bool is_complex;
    char *parent_style;
    StyleEntry *style_items;
    int nstyle_items;
    uint32_t res_id;
} ResItem;

/* Lookup Android framework attribute ID (0x0101xxxx) */
uint32_t lookup_android_attr_id(const char *name);

/* Lookup local resource ID by @type/name or @+type/name */
uint32_t lookup_res_id(ResItem *items, int nitems, const char *ref);

/* Binary AXML & ARSC */
bool encode_axml(XmlNode *root, ResItem *items, int nitems,
                 const char *pkg_override, const char *min_sdk,
                 const char *target_sdk, const char *ver_code, const char *ver_name, ABuf *out);
void collect_ids_from_xml(XmlNode *n, ResItem **items, int *nitems, int *cap);
void dump_axml_tree(const uint8_t *buf, int len);
void dump_axml_badging(const uint8_t *buf, int len, int mode); /* 0=badging, 1=packagename, 2=permissions */

int cmd_compile(int argc, char **argv);
int cmd_link(int argc, char **argv);
int cmd_dump(int argc, char **argv);

#endif
