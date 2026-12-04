#ifndef D8_H
#define D8_H

#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void *d8_malloc(size_t sz);
void *d8_calloc(size_t n, size_t sz);
void *d8_realloc(void *p, size_t sz);
char *d8_strdup(const char *s);
char *d8_strndup(const char *s, size_t n);

typedef struct {
    uint8_t *data;
    int len;
    int cap;
} DBuf;

void dbuf_init(DBuf *b);
void dbuf_u1(DBuf *b, uint8_t v);
void dbuf_u2(DBuf *b, uint16_t v);
void dbuf_u4(DBuf *b, uint32_t v);
void dbuf_uleb128(DBuf *b, uint32_t v);
void dbuf_sleb128(DBuf *b, int32_t v);
void dbuf_bytes(DBuf *b, const void *p, int n);
void dbuf_align4(DBuf *b);

typedef struct {
    uint8_t tag;
    char *utf8;
    int32_t ival;
    int64_t lval;
    float fval;
    double dval;
    uint16_t idx1;
    uint16_t idx2;
} JvmCpEntry;

typedef struct {
    uint16_t start_pc;
    uint16_t end_pc;
    uint16_t handler_pc;
    char *catch_type; /* NULL for finally/catch-all */
} JvmExc;

typedef struct {
    uint16_t access_flags;
    char *name;
    char *desc;
    uint16_t const_val_idx;
} JvmField;

typedef struct {
    uint16_t access_flags;
    char *name;
    char *desc;
    uint16_t max_stack;
    uint16_t max_locals;
    uint8_t *code;
    uint32_t code_len;
    JvmExc *excs;
    int nexcs;
} JvmMethod;

typedef struct {
    char *this_class;
    char *super_class;
    uint16_t access_flags;
    char **interfaces;
    int ninterfaces;
    char *source_file;
    JvmCpEntry *cp;
    int cp_count;
    JvmField *fields;
    int nfields;
    JvmMethod *methods;
    int nmethods;
} JvmClass;

typedef struct {
    char *output_path;
    int min_api;
    bool release;
    bool debug;
    bool intermediate;
    bool file_per_class;
    bool no_desugaring;
    bool multi_dex;
    bool force_jumbo_strings;
    bool obfuscate;
    bool randomize_pkg;
    char *repackage_prefix;
    char *pg_map_output;
    char *main_dex_list_output;
    char *keep_classes[256];
    int nkeep;
    uint32_t rand_seed;
    const char *dex_version;
} D8Opts;

extern D8Opts g_d8_opts;

bool load_input_file(const char *path, JvmClass ***out_classes, int *out_nclasses, int *out_cap);
void obfuscate_classes(JvmClass **classes, int nclasses);
bool write_dex_output(JvmClass **classes, int nclasses);

#endif
