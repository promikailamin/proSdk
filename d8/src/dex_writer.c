#include "d8.h"
#include <zlib.h>
#include <sys/stat.h>

/* --- Minimal SHA-1 (FIPS 180-4) --- */
static uint32_t rol32(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }

static void compute_sha1(const uint8_t *data, size_t len, uint8_t out[20]) {
    uint32_t h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
    size_t new_len = len + 1;
    while (new_len % 64 != 56) new_len++;
    uint8_t *msg = d8_calloc(new_len + 8, 1);
    memcpy(msg, data, len);
    msg[len] = 0x80;
    uint64_t bit_len = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; i++) msg[new_len + i] = (uint8_t)((bit_len >> ((7 - i) * 8)) & 0xFF);

    for (size_t off = 0; off < new_len + 8; off += 64) {
        uint32_t w[80];
        for (int i = 0; i < 16; i++) {
            w[i] = ((uint32_t)msg[off + i*4] << 24) | ((uint32_t)msg[off + i*4 + 1] << 16) |
                   ((uint32_t)msg[off + i*4 + 2] << 8) | msg[off + i*4 + 3];
        }
        for (int i = 16; i < 80; i++) w[i] = rol32(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
        uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
        for (int i = 0; i < 80; i++) {
            uint32_t f, k;
            if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999; }
            else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
            else { f = b ^ c ^ d; k = 0xCA62C1D6; }
            uint32_t tmp = rol32(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rol32(b, 30); b = a; a = tmp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }
    free(msg);
    uint32_t hs[5] = {h0, h1, h2, h3, h4};
    for (int i = 0; i < 5; i++) {
        out[i*4] = (uint8_t)(hs[i] >> 24);
        out[i*4+1] = (uint8_t)((hs[i] >> 16) & 0xFF);
        out[i*4+2] = (uint8_t)((hs[i] >> 8) & 0xFF);
        out[i*4+3] = (uint8_t)(hs[i] & 0xFF);
    }
}

/* --- DEX Pools --- */
typedef struct { char *s; uint32_t data_off; } DexStr;
typedef struct { uint32_t desc_str_idx; } DexType;
typedef struct {
    uint32_t shorty_str_idx;
    uint32_t ret_type_idx;
    uint32_t *param_type_idxs;
    int nparams;
    uint32_t params_off;
} DexProto;
typedef struct { uint16_t class_idx; uint16_t type_idx; uint32_t name_idx; } DexField;
typedef struct { uint16_t class_idx; uint16_t proto_idx; uint32_t name_idx; } DexMethod;

typedef struct {
    uint32_t class_idx;
    uint32_t access_flags;
    uint32_t superclass_idx;
    uint32_t interfaces_off;
    uint32_t source_file_idx;
    uint32_t class_data_off;
    uint32_t *iface_type_idxs;
    int ninterfaces;
    uint32_t *sfield_idxs; uint32_t *sfield_flags; int nsfields;
    uint32_t *ifield_idxs; uint32_t *ifield_flags; int nifields;
    uint32_t *dmethod_idxs; uint32_t *dmethod_flags; uint32_t *dmethod_code_off; int ndmethods;
    uint32_t *vmethod_idxs; uint32_t *vmethod_flags; uint32_t *vmethod_code_off; int nvmethods;
} DexClassDef;

typedef struct {
    char **strs; int nstrs; int cap_strs;
    char **types; int ntypes; int cap_types;
    struct { char *ret; char **params; int np; char *shorty; } *protos; int nprotos; int cap_protos;
    struct { char *cls; char *type; char *name; } *fields; int nfields; int cap_fields;
    struct { char *cls; char *name; char *desc; } *methods; int nmethods; int cap_methods;

    DexStr *s_tab;
    DexType *t_tab;
    DexProto *p_tab;
    DexField *f_tab;
    DexMethod *m_tab;

    int *ht_strs; int hcap_strs;
    int *ht_types; int hcap_types;
    int *ht_protos; int hcap_protos;
    int *ht_fields; int hcap_fields;
    int *ht_methods; int hcap_methods;
} DexPool;

static uint32_t d8_fnv1a(const char *s) {
    uint32_t h = 2166136261u;
    for (; *s; s++) { h ^= (uint8_t)*s; h *= 16777619u; }
    return h;
}
static uint32_t d8_fnv1a_mix(uint32_t h, const char *s) {
    h ^= 0xFFu; h *= 16777619u;
    for (; *s; s++) { h ^= (uint8_t)*s; h *= 16777619u; }
    return h;
}

static int pool_add_str(DexPool *p, const char *s) {
    if (!s) s = "";
    if (!p->ht_strs || (p->nstrs + 1) * 2 >= p->hcap_strs) {
        int nc = p->hcap_strs ? p->hcap_strs * 2 : 512;
        free(p->ht_strs); p->ht_strs = d8_malloc((size_t)nc * sizeof(int));
        for (int i = 0; i < nc; i++) p->ht_strs[i] = -1;
        p->hcap_strs = nc;
        uint32_t m = (uint32_t)(nc - 1);
        for (int i = 0; i < p->nstrs; i++) {
            uint32_t idx = d8_fnv1a(p->strs[i]) & m;
            while (p->ht_strs[idx] != -1) idx = (idx + 1) & m;
            p->ht_strs[idx] = i;
        }
    }
    uint32_t m = (uint32_t)(p->hcap_strs - 1);
    uint32_t idx = d8_fnv1a(s) & m;
    while (p->ht_strs[idx] != -1) {
        int ei = p->ht_strs[idx];
        if (strcmp(p->strs[ei], s) == 0) return ei;
        idx = (idx + 1) & m;
    }
    if (p->nstrs >= p->cap_strs) { p->cap_strs = p->cap_strs ? p->cap_strs * 2 : 256; p->strs = d8_realloc(p->strs, (size_t)p->cap_strs * sizeof(char *)); }
    int pos = p->nstrs++;
    p->strs[pos] = d8_strdup(s);
    p->ht_strs[idx] = pos;
    return pos;
}

static int pool_add_type(DexPool *p, const char *desc) {
    pool_add_str(p, desc);
    if (!p->ht_types || (p->ntypes + 1) * 2 >= p->hcap_types) {
        int nc = p->hcap_types ? p->hcap_types * 2 : 256;
        free(p->ht_types); p->ht_types = d8_malloc((size_t)nc * sizeof(int));
        for (int i = 0; i < nc; i++) p->ht_types[i] = -1;
        p->hcap_types = nc;
        uint32_t m = (uint32_t)(nc - 1);
        for (int i = 0; i < p->ntypes; i++) {
            uint32_t idx = d8_fnv1a(p->types[i]) & m;
            while (p->ht_types[idx] != -1) idx = (idx + 1) & m;
            p->ht_types[idx] = i;
        }
    }
    uint32_t m = (uint32_t)(p->hcap_types - 1);
    uint32_t idx = d8_fnv1a(desc) & m;
    while (p->ht_types[idx] != -1) {
        int ei = p->ht_types[idx];
        if (strcmp(p->types[ei], desc) == 0) return ei;
        idx = (idx + 1) & m;
    }
    if (p->ntypes >= p->cap_types) { p->cap_types = p->cap_types ? p->cap_types * 2 : 128; p->types = d8_realloc(p->types, (size_t)p->cap_types * sizeof(char *)); }
    int pos = p->ntypes++;
    p->types[pos] = d8_strdup(desc);
    p->ht_types[idx] = pos;
    return pos;
}

static char *internal_to_desc(const char *iname) {
    if (!iname) return d8_strdup("Ljava/lang/Object;");
    if (iname[0] == '[' || (iname[0] == 'L' && iname[strlen(iname)-1] == ';')) return d8_strdup(iname);
    size_t l = strlen(iname);
    char *res = d8_malloc(l + 3);
    snprintf(res, l + 3, "L%s;", iname);
    return res;
}

static const char *parse_one_desc(const char **pp, char *buf, size_t sz) {
    const char *s = *pp;
    if (*s == '[') {
        const char *start = s;
        while (*s == '[') s++;
        if (*s == 'L') { while (*s && *s != ';') s++; if (*s == ';') s++; }
        else if (*s) s++;
        size_t l = (size_t)(s - start);
        if (l >= sz) l = sz - 1;
        memcpy(buf, start, l); buf[l] = '\0';
        *pp = s;
        return buf;
    } else if (*s == 'L') {
        const char *start = s;
        while (*s && *s != ';') s++;
        if (*s == ';') s++;
        size_t l = (size_t)(s - start);
        if (l >= sz) l = sz - 1;
        memcpy(buf, start, l); buf[l] = '\0';
        *pp = s;
        return buf;
    } else {
        buf[0] = *s++; buf[1] = '\0';
        *pp = s;
        return buf;
    }
}

static void pool_add_proto(DexPool *p, const char *desc) {
    const char *lp = strchr(desc, '('), *rp = strchr(desc, ')');
    if (!lp || !rp) return;
    char *params[64]; int np = 0;
    const char *cur = lp + 1;
    char shorty[66]; int si = 1;
    while (cur < rp && np < 64) {
        char tb[512]; parse_one_desc(&cur, tb, sizeof(tb));
        params[np++] = d8_strdup(tb);
        pool_add_type(p, tb);
        shorty[si++] = (tb[0] == '[' || tb[0] == 'L') ? 'L' : tb[0];
    }
    const char *rptr = rp + 1; char rb[512];
    parse_one_desc(&rptr, rb, sizeof(rb));
    pool_add_type(p, rb);
    shorty[0] = (rb[0] == '[' || rb[0] == 'L') ? 'L' : rb[0];
    shorty[si] = '\0';
    pool_add_str(p, shorty);

    /* hash-based proto lookup (was a linear scan over every proto per added method) */
    uint32_t ph = d8_fnv1a(rb);
    for (int k = 0; k < np; k++) ph = d8_fnv1a_mix(ph, params[k]);
    if (!p->ht_protos || (p->nprotos + 1) * 2 >= p->hcap_protos) {
        int nc = p->hcap_protos ? p->hcap_protos * 2 : 256;
        free(p->ht_protos); p->ht_protos = d8_malloc((size_t)nc * sizeof(int));
        for (int i = 0; i < nc; i++) p->ht_protos[i] = -1;
        p->hcap_protos = nc;
        uint32_t m = (uint32_t)(nc - 1);
        for (int i = 0; i < p->nprotos; i++) {
            uint32_t h = d8_fnv1a(p->protos[i].ret);
            for (int k = 0; k < p->protos[i].np; k++) h = d8_fnv1a_mix(h, p->protos[i].params[k]);
            uint32_t ix = h & m;
            while (p->ht_protos[ix] != -1) ix = (ix + 1) & m;
            p->ht_protos[ix] = i;
        }
    }
    uint32_t pm = (uint32_t)(p->hcap_protos - 1);
    uint32_t pix = ph & pm;
    while (p->ht_protos[pix] != -1) {
        int i = p->ht_protos[pix];
        if (p->protos[i].np == np && strcmp(p->protos[i].ret, rb) == 0) {
            bool same = true;
            for (int k = 0; k < np; k++) if (strcmp(p->protos[i].params[k], params[k]) != 0) { same = false; break; }
            if (same) { for (int k = 0; k < np; k++) free(params[k]); return; }
        }
        pix = (pix + 1) & pm;
    }
    if (p->nprotos >= p->cap_protos) { p->cap_protos = p->cap_protos ? p->cap_protos * 2 : 64; p->protos = d8_realloc(p->protos, (size_t)p->cap_protos * sizeof(*p->protos)); }
    int id = p->nprotos++;
    p->ht_protos[pix] = id;
    p->protos[id].ret = d8_strdup(rb);
    p->protos[id].np = np;
    p->protos[id].params = d8_malloc((size_t)(np ? np : 1) * sizeof(char *));
    for (int k = 0; k < np; k++) p->protos[id].params[k] = params[k];
    p->protos[id].shorty = d8_strdup(shorty);
}

static void pool_add_field(DexPool *p, const char *cls_desc, const char *name, const char *type_desc) {
    pool_add_type(p, cls_desc); pool_add_type(p, type_desc); pool_add_str(p, name);
    if (!p->ht_fields || (p->nfields + 1) * 2 >= p->hcap_fields) {
        int nc = p->hcap_fields ? p->hcap_fields * 2 : 256;
        free(p->ht_fields); p->ht_fields = d8_malloc((size_t)nc * sizeof(int));
        for (int i = 0; i < nc; i++) p->ht_fields[i] = -1;
        p->hcap_fields = nc;
        uint32_t m = (uint32_t)(nc - 1);
        for (int i = 0; i < p->nfields; i++) {
            uint32_t h = d8_fnv1a_mix(d8_fnv1a_mix(d8_fnv1a(p->fields[i].cls), p->fields[i].name), p->fields[i].type);
            uint32_t idx = h & m;
            while (p->ht_fields[idx] != -1) idx = (idx + 1) & m;
            p->ht_fields[idx] = i;
        }
    }
    uint32_t m = (uint32_t)(p->hcap_fields - 1);
    uint32_t idx = d8_fnv1a_mix(d8_fnv1a_mix(d8_fnv1a(cls_desc), name), type_desc) & m;
    while (p->ht_fields[idx] != -1) {
        int i = p->ht_fields[idx];
        if (strcmp(p->fields[i].cls, cls_desc) == 0 && strcmp(p->fields[i].name, name) == 0 &&
            strcmp(p->fields[i].type, type_desc) == 0) return;
        idx = (idx + 1) & m;
    }
    if (p->nfields >= p->cap_fields) { p->cap_fields = p->cap_fields ? p->cap_fields * 2 : 128; p->fields = d8_realloc(p->fields, (size_t)p->cap_fields * sizeof(*p->fields)); }
    int id = p->nfields++;
    p->fields[id].cls = d8_strdup(cls_desc); p->fields[id].name = d8_strdup(name); p->fields[id].type = d8_strdup(type_desc);
    p->ht_fields[idx] = id;
}

static void pool_add_method(DexPool *p, const char *cls_desc, const char *name, const char *desc) {
    pool_add_type(p, cls_desc); pool_add_str(p, name); pool_add_proto(p, desc);
    if (!p->ht_methods || (p->nmethods + 1) * 2 >= p->hcap_methods) {
        int nc = p->hcap_methods ? p->hcap_methods * 2 : 512;
        free(p->ht_methods); p->ht_methods = d8_malloc((size_t)nc * sizeof(int));
        for (int i = 0; i < nc; i++) p->ht_methods[i] = -1;
        p->hcap_methods = nc;
        uint32_t m = (uint32_t)(nc - 1);
        for (int i = 0; i < p->nmethods; i++) {
            uint32_t h = d8_fnv1a_mix(d8_fnv1a_mix(d8_fnv1a(p->methods[i].cls), p->methods[i].name), p->methods[i].desc);
            uint32_t idx = h & m;
            while (p->ht_methods[idx] != -1) idx = (idx + 1) & m;
            p->ht_methods[idx] = i;
        }
    }
    uint32_t m = (uint32_t)(p->hcap_methods - 1);
    uint32_t idx = d8_fnv1a_mix(d8_fnv1a_mix(d8_fnv1a(cls_desc), name), desc) & m;
    while (p->ht_methods[idx] != -1) {
        int i = p->ht_methods[idx];
        if (strcmp(p->methods[i].cls, cls_desc) == 0 && strcmp(p->methods[i].name, name) == 0 &&
            strcmp(p->methods[i].desc, desc) == 0) return;
        idx = (idx + 1) & m;
    }
    if (p->nmethods >= p->cap_methods) { p->cap_methods = p->cap_methods ? p->cap_methods * 2 : 256; p->methods = d8_realloc(p->methods, (size_t)p->cap_methods * sizeof(*p->methods)); }
    int id = p->nmethods++;
    p->methods[id].cls = d8_strdup(cls_desc); p->methods[id].name = d8_strdup(name); p->methods[id].desc = d8_strdup(desc);
    p->ht_methods[idx] = id;
}

static int cmp_str(const void *a, const void *b) { return strcmp(((const DexStr *)a)->s, ((const DexStr *)b)->s); }
static int cmp_type(const void *a, const void *b) {
    uint32_t ia = ((const DexType *)a)->desc_str_idx, ib = ((const DexType *)b)->desc_str_idx;
    return (ia < ib) ? -1 : (ia > ib ? 1 : 0);
}
static int cmp_proto(const void *a, const void *b) {
    const DexProto *pa = a, *pb = b;
    if (pa->ret_type_idx != pb->ret_type_idx) return pa->ret_type_idx < pb->ret_type_idx ? -1 : 1;
    int minp = pa->nparams < pb->nparams ? pa->nparams : pb->nparams;
    for (int i = 0; i < minp; i++) {
        if (pa->param_type_idxs[i] != pb->param_type_idxs[i])
            return pa->param_type_idxs[i] < pb->param_type_idxs[i] ? -1 : 1;
    }
    return pa->nparams < pb->nparams ? -1 : (pa->nparams > pb->nparams ? 1 : 0);
}
static int cmp_field(const void *a, const void *b) {
    const DexField *fa = a, *fb = b;
    if (fa->class_idx != fb->class_idx) return fa->class_idx < fb->class_idx ? -1 : 1;
    if (fa->name_idx != fb->name_idx) return fa->name_idx < fb->name_idx ? -1 : 1;
    return fa->type_idx < fb->type_idx ? -1 : (fa->type_idx > fb->type_idx ? 1 : 0);
}
static int cmp_method(const void *a, const void *b) {
    const DexMethod *ma = a, *mb = b;
    if (ma->class_idx != mb->class_idx) return ma->class_idx < mb->class_idx ? -1 : 1;
    if (ma->name_idx != mb->name_idx) return ma->name_idx < mb->name_idx ? -1 : 1;
    return ma->proto_idx < mb->proto_idx ? -1 : (ma->proto_idx > mb->proto_idx ? 1 : 0);
}

static uint32_t find_str_idx(DexPool *p, const char *s) {
    if (!s) s = "";
    int lo = 0, hi = p->nstrs - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        int c = strcmp(p->s_tab[mid].s, s);
        if (c == 0) return (uint32_t)mid;
        if (c < 0) lo = mid + 1; else hi = mid - 1;
    }
    return 0;
}
static uint32_t find_type_idx(DexPool *p, const char *desc) {
    uint32_t si = find_str_idx(p, desc);
    int lo = 0, hi = p->ntypes - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (p->t_tab[mid].desc_str_idx == si) return (uint32_t)mid;
        if (p->t_tab[mid].desc_str_idx < si) lo = mid + 1; else hi = mid - 1;
    }
    return 0;
}
static uint32_t find_proto_idx(DexPool *p, const char *desc) {
    const char *lp = strchr(desc, '('), *rp = strchr(desc, ')');
    uint32_t pt[64]; int np = 0;
    const char *cur = lp + 1;
    while (cur < rp && np < 64) { char tb[512]; parse_one_desc(&cur, tb, sizeof(tb)); pt[np++] = find_type_idx(p, tb); }
    const char *rptr = rp + 1; char rb[512]; parse_one_desc(&rptr, rb, sizeof(rb));
    uint32_t ridx = find_type_idx(p, rb);
    DexProto key;
    memset(&key, 0, sizeof(key));
    key.ret_type_idx = ridx;
    key.nparams = np;
    key.param_type_idxs = pt;
    DexProto *res = bsearch(&key, p->p_tab, (size_t)p->nprotos, sizeof(DexProto), cmp_proto);
    return res ? (uint32_t)(res - p->p_tab) : 0;
}
static uint32_t find_field_idx(DexPool *p, const char *cls_desc, const char *name, const char *type_desc) {
    DexField key;
    key.class_idx = (uint16_t)find_type_idx(p, cls_desc);
    key.type_idx = (uint16_t)find_type_idx(p, type_desc);
    key.name_idx = find_str_idx(p, name);
    DexField *res = bsearch(&key, p->f_tab, (size_t)p->nfields, sizeof(DexField), cmp_field);
    return res ? (uint32_t)(res - p->f_tab) : 0;
}
static uint32_t find_method_idx(DexPool *p, const char *cls_desc, const char *name, const char *desc) {
    DexMethod key;
    key.class_idx = (uint16_t)find_type_idx(p, cls_desc);
    key.proto_idx = (uint16_t)find_proto_idx(p, desc);
    key.name_idx = find_str_idx(p, name);
    DexMethod *res = bsearch(&key, p->m_tab, (size_t)p->nmethods, sizeof(DexMethod), cmp_method);
    return res ? (uint32_t)(res - p->m_tab) : 0;
}

static int count_param_regs(const char *desc, bool is_static) {
    int regs = is_static ? 0 : 1;
    const char *lp = strchr(desc, '('), *rp = strchr(desc, ')');
    if (!lp || !rp) return regs;
    const char *cur = lp + 1;
    while (cur < rp) {
        char tb[512]; parse_one_desc(&cur, tb, sizeof(tb));
        regs += (tb[0] == 'J' || tb[0] == 'D') ? 2 : 1;
    }
    return regs;
}

static const char *cp_utf8_at(JvmClass *jc, uint16_t idx) {
    if (idx < jc->cp_count && jc->cp[idx].tag == 1 && jc->cp[idx].utf8) return jc->cp[idx].utf8;
    return "";
}
static const char *cp_cls_at(JvmClass *jc, uint16_t idx) {
    if (idx < jc->cp_count && jc->cp[idx].tag == 7) return cp_utf8_at(jc, jc->cp[idx].idx1);
    return "java/lang/Object";
}
static void cp_ref_at(JvmClass *jc, uint16_t idx, const char **cls, const char **name, const char **desc) {
    if (idx < jc->cp_count && (jc->cp[idx].tag == 9 || jc->cp[idx].tag == 10 || jc->cp[idx].tag == 11)) {
        *cls = cp_cls_at(jc, jc->cp[idx].idx1);
        uint16_t nat = jc->cp[idx].idx2;
        if (nat < jc->cp_count && jc->cp[nat].tag == 12) {
            *name = cp_utf8_at(jc, jc->cp[nat].idx1);
            *desc = cp_utf8_at(jc, jc->cp[nat].idx2);
            return;
        }
    }
    *cls = "java/lang/Object"; *name = "x"; *desc = "()V";
}

static void scan_class_refs(DexPool *p, JvmClass *jc) {
    char *cdesc = internal_to_desc(jc->this_class); pool_add_type(p, cdesc); free(cdesc);
    if (jc->super_class) { char *sdesc = internal_to_desc(jc->super_class); pool_add_type(p, sdesc); free(sdesc); }
    if (jc->source_file && g_d8_opts.debug) pool_add_str(p, jc->source_file);
    for (int i = 0; i < jc->ninterfaces; i++) { char *idesc = internal_to_desc(jc->interfaces[i]); pool_add_type(p, idesc); free(idesc); }
    for (int i = 0; i < jc->nfields; i++) {
        char *fcls = internal_to_desc(jc->this_class); pool_add_field(p, fcls, jc->fields[i].name, jc->fields[i].desc); free(fcls);
    }
    for (int i = 0; i < jc->nmethods; i++) {
        char *mcls = internal_to_desc(jc->this_class); pool_add_method(p, mcls, jc->methods[i].name, jc->methods[i].desc); free(mcls);
        for (int e = 0; e < jc->methods[i].nexcs; e++) {
            if (jc->methods[i].excs[e].catch_type) {
                char *ed = internal_to_desc(jc->methods[i].excs[e].catch_type);
                pool_add_type(p, ed); free(ed);
            }
        }
        /* Scan for newarray primitive array types */
        const uint8_t *c = jc->methods[i].code;
        for (uint32_t pc = 0; pc + 1 < jc->methods[i].code_len; pc++) {
            if (c[pc] == 0xBC) {
                static const char *ATYPES[] = {"[Z","[C","[F","[D","[B","[S","[I","[J"};
                uint8_t at = c[pc + 1];
                if (at >= 4 && at <= 11) pool_add_type(p, ATYPES[at - 4]);
            }
        }
    }
    for (int i = 1; i < jc->cp_count; i++) {
        uint8_t tag = jc->cp[i].tag;
        if (tag == 7) {
            const char *raw = cp_utf8_at(jc, jc->cp[i].idx1);
            char *td = internal_to_desc(raw); pool_add_type(p, td); free(td);
            if (raw[0] != '[') {
                size_t l = strlen(raw);
                char *arrd = d8_malloc(l + 4); snprintf(arrd, l + 4, "[L%s;", raw);
                pool_add_type(p, arrd); free(arrd);
            }
        } else if (tag == 8) {
            pool_add_str(p, cp_utf8_at(jc, jc->cp[i].idx1));
        } else if (tag == 9) {
            const char *c, *n, *d; cp_ref_at(jc, (uint16_t)i, &c, &n, &d);
            char *cd = internal_to_desc(c); pool_add_field(p, cd, n, d); free(cd);
        } else if (tag == 10 || tag == 11) {
            const char *c, *n, *d; cp_ref_at(jc, (uint16_t)i, &c, &n, &d);
            char *cd = internal_to_desc(c); pool_add_method(p, cd, n, d); free(cd);
        }
    }
}

/* --- JVM -> Dalvik Bytecode Translator --- */
typedef struct { uint16_t *insns; int len; int cap; } DCode;

static void dc_emit(DCode *dc, uint16_t w) {
    if (dc->len + 1 >= dc->cap) { dc->cap = dc->cap ? dc->cap * 2 : 256; dc->insns = d8_realloc(dc->insns, (size_t)dc->cap * 2); }
    dc->insns[dc->len++] = w;
}
static void dc_fmt10x(DCode *dc, uint8_t op) { dc_emit(dc, op); }
static void dc_fmt11n(DCode *dc, uint8_t op, uint8_t a, int8_t b) { dc_emit(dc, (uint16_t)(op | ((a & 0xF) << 8) | ((b & 0xF) << 12))); }
static void dc_fmt11x(DCode *dc, uint8_t op, uint8_t aa) { dc_emit(dc, (uint16_t)(op | (aa << 8))); }
static void dc_fmt12x(DCode *dc, uint8_t op, uint8_t a, uint8_t b) { dc_emit(dc, (uint16_t)(op | ((a & 0xF) << 8) | ((b & 0xF) << 12))); }
static void dc_fmt21s(DCode *dc, uint8_t op, uint8_t aa, int16_t bbbb) { dc_emit(dc, (uint16_t)(op | (aa << 8))); dc_emit(dc, (uint16_t)bbbb); }
static void dc_fmt21c(DCode *dc, uint8_t op, uint8_t aa, uint16_t bbbb) { dc_emit(dc, (uint16_t)(op | (aa << 8))); dc_emit(dc, bbbb); }
static void dc_fmt31i(DCode *dc, uint8_t op, uint8_t aa, uint32_t bbbbbbbb) {
    dc_emit(dc, (uint16_t)(op | (aa << 8)));
    dc_emit(dc, (uint16_t)(bbbbbbbb & 0xFFFF)); dc_emit(dc, (uint16_t)(bbbbbbbb >> 16));
}
static void dc_fmt51l(DCode *dc, uint8_t op, uint8_t aa, uint64_t val) {
    dc_emit(dc, (uint16_t)(op | (aa << 8)));
    for (int i = 0; i < 4; i++) dc_emit(dc, (uint16_t)((val >> (i * 16)) & 0xFFFF));
}
static void dc_fmt22x(DCode *dc, uint8_t op, uint8_t aa, uint16_t bbbb) { dc_emit(dc, (uint16_t)(op | (aa << 8))); dc_emit(dc, bbbb); }
static void dc_fmt22c(DCode *dc, uint8_t op, uint8_t a, uint8_t b, uint16_t cccc) {
    dc_emit(dc, (uint16_t)(op | ((a & 0xF) << 8) | ((b & 0xF) << 12))); dc_emit(dc, cccc);
}
static void dc_fmt23x(DCode *dc, uint8_t op, uint8_t aa, uint8_t bb, uint8_t cc) {
    dc_emit(dc, (uint16_t)(op | (aa << 8))); dc_emit(dc, (uint16_t)(bb | (cc << 8)));
}
static void dc_fmt35c(DCode *dc, uint8_t op, int argc, uint8_t *args, uint16_t midx) {
    uint8_t g = (argc >= 5) ? args[4] : 0;
    dc_emit(dc, (uint16_t)(op | ((g & 0xF) << 8) | ((argc & 0xF) << 12)));
    dc_emit(dc, midx);
    uint16_t w2 = 0;
    if (argc >= 1) w2 |= (args[0] & 0xF);
    if (argc >= 2) w2 |= (uint16_t)((args[1] & 0xF) << 4);
    if (argc >= 3) w2 |= (uint16_t)((args[2] & 0xF) << 8);
    if (argc >= 4) w2 |= (uint16_t)((args[3] & 0xF) << 12);
    dc_emit(dc, w2);
}
static void dc_fmt3rc(DCode *dc, uint8_t op, uint8_t count, uint16_t midx, uint16_t first_reg) {
    dc_emit(dc, (uint16_t)(op | (count << 8)));
    dc_emit(dc, midx);
    dc_emit(dc, first_reg);
}

static void emit_const32(DCode *dc, uint8_t reg, int32_t val) {
    if (reg < 16 && val >= -8 && val <= 7) dc_fmt11n(dc, 0x12, reg, (int8_t)val);
    else if (val >= -32768 && val <= 32767) dc_fmt21s(dc, 0x13, reg, (int16_t)val);
    else dc_fmt31i(dc, 0x14, reg, (uint32_t)val);
}

static void emit_move_safe(DCode *dc, uint8_t op12x, uint8_t op22x, uint8_t dst, uint8_t src) {
    if (dst < 16 && src < 16) dc_fmt12x(dc, op12x, dst, src);
    else dc_fmt22x(dc, op22x, dst, src);
}

static void emit_fmt12x_safe(DCode *dc, uint8_t op, uint8_t dst, uint8_t src, bool dst_wide, bool src_wide, bool src_obj) {
    if (dst < 16 && src < 16) { dc_fmt12x(dc, op, dst, src); return; }
    uint8_t rd = (dst < 16) ? dst : 0;
    uint8_t rs = (src < 16) ? src : 0;
    if (src >= 16) emit_move_safe(dc, src_obj ? 0x07 : (src_wide ? 0x04 : 0x01), src_obj ? 0x08 : (src_wide ? 0x05 : 0x02), 0, src);
    dc_fmt12x(dc, op, rd, rs);
    if (dst >= 16) emit_move_safe(dc, dst_wide ? 0x04 : 0x01, dst_wide ? 0x05 : 0x02, dst, 0);
}

static void emit_fmt22c_safe(DCode *dc, uint8_t op, uint8_t a, uint8_t b, uint16_t cccc,
                             bool a_is_dst, bool a_obj, bool a_wide, bool b_obj) {
    if (a < 16 && b < 16) { dc_fmt22c(dc, op, a, b, cccc); return; }
    uint8_t rb = (b < 16) ? b : 2;
    if (b >= 16) emit_move_safe(dc, b_obj ? 0x07 : 0x01, b_obj ? 0x08 : 0x02, 2, b);
    if (a_is_dst) {
        uint8_t ra = (a < 16) ? a : 0;
        dc_fmt22c(dc, op, ra, rb, cccc);
        if (a >= 16) emit_move_safe(dc, a_obj ? 0x07 : (a_wide ? 0x04 : 0x01), a_obj ? 0x08 : (a_wide ? 0x05 : 0x02), a, 0);
    } else {
        uint8_t ra = (a < 16) ? a : 0;
        if (a >= 16) emit_move_safe(dc, a_obj ? 0x07 : (a_wide ? 0x04 : 0x01), a_obj ? 0x08 : (a_wide ? 0x05 : 0x02), 0, a);
        dc_fmt22c(dc, op, ra, rb, cccc);
    }
}

typedef struct { int dc_pos; int jvm_target; } DBranch;

static uint32_t translate_method_code(DexPool *p, JvmClass *jc, JvmMethod *jm, DBuf *data_buf) {
    if (!jm->code || jm->code_len == 0) return 0;

    bool is_static = (jm->access_flags & 0x0008) != 0;
    int ins_size = count_param_regs(jm->desc, is_static);
    int locals = jm->max_locals;
    if (ins_size > locals) locals = ins_size;
    int reg_shift = (locals + 8 > 15) ? 3 : 0;
    int sp_base = reg_shift + locals;
    int max_reg_used = sp_base;
    if (max_reg_used < ins_size - 1) max_reg_used = ins_size - 1;

    DCode dc = {0};
    int prol_patch[64], prol_off[64], nprol = 0;
    {
        int po = 0;
        if (!is_static) {
            dc_fmt22x(&dc, 0x08 /* move-object/from16 */, (uint8_t)(reg_shift + po), 0);
            prol_patch[nprol] = dc.len - 1; prol_off[nprol++] = po++;
        }
        const char *dp = strchr(jm->desc, '(');
        if (dp) {
            dp++;
            while (*dp && *dp != ')') {
                uint8_t mop = 0x02; int sz = 1;
                if (*dp == 'J' || *dp == 'D') { mop = 0x05; sz = 2; dp++; }
                else if (*dp == 'L') { mop = 0x08; while (*dp && *dp != ';') dp++; if (*dp == ';') dp++; }
                else if (*dp == '[') { mop = 0x08; while (*dp == '[') dp++; if (*dp == 'L') { while (*dp && *dp != ';') dp++; if (*dp == ';') dp++; } else if (*dp) dp++; }
                else dp++;
                if (nprol < 64) {
                    dc_fmt22x(&dc, mop, (uint8_t)(reg_shift + po), 0);
                    prol_patch[nprol] = dc.len - 1; prol_off[nprol++] = po;
                }
                po += sz;
            }
        }
    }

    int *jvm_to_dc = d8_calloc((size_t)(jm->code_len + 1), sizeof(int));
    DBranch branches[1024];
    int nbranches = 0;
    int outs_size = 0;

    int sp = 0;
    const uint8_t *c = jm->code;
    int clen = (int)jm->code_len;
    int pc = 0;
    /* Operand-stack depth at each forward branch target, so code after goto/return/athrow
       resumes with the correct depth (otherwise values land in the wrong registers). */
    int *target_sp = malloc(sizeof(int) * (size_t)(clen + 1));
    for (int i = 0; i <= clen; i++) target_sp[i] = -1;
    bool prev_uncond = false;

    while (pc < clen) {
        jvm_to_dc[pc] = dc.len;
        if (prev_uncond && target_sp[pc] >= 0) sp = target_sp[pc];
        /* If this PC is an exception handler target, emit move-exception */
        for (int e = 0; e < jm->nexcs; e++) {
            if (jm->excs[e].handler_pc == pc) {
                sp = 0;
                dc_fmt11x(&dc, 0x0D /* move-exception */, (uint8_t)(sp_base + sp++));
                break;
            }
        }
        uint8_t op = c[pc++];
        #define TRACK(r) ({ int _r = (r); if (_r > max_reg_used) max_reg_used = _r; (uint8_t)_r; })
        #define LV(idx)  TRACK(reg_shift + (idx))
        #define REG(off) TRACK(sp_base + (off))
        #define PUSH_REG() TRACK(sp_base + (sp++))
        #define POP_REG()  ((uint8_t)(sp_base + (--sp)))

        switch (op) {
            case 0x00: dc_fmt10x(&dc, 0x00); break;
            case 0x01: emit_const32(&dc, PUSH_REG(), 0); break;
            case 0x02: case 0x03: case 0x04: case 0x05: case 0x06: case 0x07: case 0x08:
                emit_const32(&dc, PUSH_REG(), (int32_t)op - 0x03); break;
            case 0x09: case 0x0A:
                dc_fmt51l(&dc, 0x18 /* const-wide */, PUSH_REG(), (uint64_t)(op - 0x09)); sp++; break;
            case 0x0B: case 0x0C: case 0x0D: {
                float f = (float)(op - 0x0B); uint32_t bits; memcpy(&bits, &f, 4);
                dc_fmt31i(&dc, 0x14, PUSH_REG(), bits); break;
            }
            case 0x0E: case 0x0F: {
                double d = (double)(op - 0x0E); uint64_t bits; memcpy(&bits, &d, 8);
                dc_fmt51l(&dc, 0x18, PUSH_REG(), bits); sp++; break;
            }
            case 0x10: emit_const32(&dc, PUSH_REG(), (int8_t)c[pc++]); break;
            case 0x11: { int16_t v = (int16_t)((c[pc] << 8) | c[pc+1]); pc += 2; emit_const32(&dc, PUSH_REG(), v); break; }
            case 0x12: case 0x13: {
                uint16_t idx = (op == 0x12) ? c[pc++] : (uint16_t)((c[pc] << 8) | c[pc+1]);
                if (op == 0x13) pc += 2;
                if (idx < jc->cp_count && jc->cp[idx].tag == 8) {
                    uint32_t si = find_str_idx(p, cp_utf8_at(jc, jc->cp[idx].idx1));
                    if (g_d8_opts.force_jumbo_strings || si >= 65536) dc_fmt31i(&dc, 0x1B, PUSH_REG(), si);
                    else dc_fmt21c(&dc, 0x1A /* const-string */, PUSH_REG(), (uint16_t)si);
                } else if (idx < jc->cp_count && jc->cp[idx].tag == 3) {
                    emit_const32(&dc, PUSH_REG(), jc->cp[idx].ival);
                } else if (idx < jc->cp_count && jc->cp[idx].tag == 4) {
                    uint32_t bits; memcpy(&bits, &jc->cp[idx].fval, 4);
                    dc_fmt31i(&dc, 0x14, PUSH_REG(), bits);
                } else {
                    emit_const32(&dc, PUSH_REG(), 0);
                }
                break;
            }
            case 0x14: {
                uint16_t idx = (uint16_t)((c[pc] << 8) | c[pc+1]); pc += 2;
                uint64_t bits = 0;
                if (idx < jc->cp_count && jc->cp[idx].tag == 5) bits = (uint64_t)jc->cp[idx].lval;
                else if (idx < jc->cp_count && jc->cp[idx].tag == 6) memcpy(&bits, &jc->cp[idx].dval, 8);
                dc_fmt51l(&dc, 0x18, PUSH_REG(), bits); sp++; break;
            }
            case 0x15: case 0x17: emit_move_safe(&dc, 0x01, 0x02, PUSH_REG(), LV(c[pc++])); break;
            case 0x16: case 0x18: { uint8_t lv = c[pc++]; TRACK(reg_shift + lv + 1); uint8_t d = PUSH_REG(); TRACK(sp_base + sp); sp++; emit_move_safe(&dc, 0x04, 0x05, d, LV(lv)); break; }
            case 0x19: emit_move_safe(&dc, 0x07, 0x08, PUSH_REG(), LV(c[pc++])); break;
            case 0x1A: case 0x1B: case 0x1C: case 0x1D: emit_move_safe(&dc, 0x01, 0x02, PUSH_REG(), LV(op - 0x1A)); break;
            case 0x1E: case 0x1F: case 0x20: case 0x21: { uint8_t lv = (uint8_t)(op - 0x1E); TRACK(reg_shift + lv + 1); uint8_t d = PUSH_REG(); TRACK(sp_base + sp); sp++; emit_move_safe(&dc, 0x04, 0x05, d, LV(lv)); break; }
            case 0x22: case 0x23: case 0x24: case 0x25: emit_move_safe(&dc, 0x01, 0x02, PUSH_REG(), LV(op - 0x22)); break;
            case 0x26: case 0x27: case 0x28: case 0x29: { uint8_t lv = (uint8_t)(op - 0x26); TRACK(reg_shift + lv + 1); uint8_t d = PUSH_REG(); TRACK(sp_base + sp); sp++; emit_move_safe(&dc, 0x04, 0x05, d, LV(lv)); break; }
            case 0x2A: case 0x2B: case 0x2C: case 0x2D: emit_move_safe(&dc, 0x07, 0x08, PUSH_REG(), LV(op - 0x2A)); break;
            case 0x2E: case 0x30: case 0x33: case 0x34: case 0x35: {
                uint8_t idx = POP_REG(), arr = POP_REG();
                dc_fmt23x(&dc, 0x44, PUSH_REG(), arr, idx); break;
            }
            case 0x2F: case 0x31: {
                uint8_t idx = POP_REG(), arr = POP_REG();
                dc_fmt23x(&dc, 0x45, PUSH_REG(), arr, idx); sp++; break;
            }
            case 0x32: { uint8_t idx = POP_REG(), arr = POP_REG(); dc_fmt23x(&dc, 0x46, PUSH_REG(), arr, idx); break; }
            case 0x36: case 0x38: emit_move_safe(&dc, 0x01, 0x02, LV(c[pc++]), POP_REG()); break;
            case 0x37: case 0x39: { uint8_t lv = c[pc++]; TRACK(reg_shift + lv + 1); sp--; emit_move_safe(&dc, 0x04, 0x05, LV(lv), POP_REG()); break; }
            case 0x3A: emit_move_safe(&dc, 0x07, 0x08, LV(c[pc++]), POP_REG()); break;
            case 0x3B: case 0x3C: case 0x3D: case 0x3E: emit_move_safe(&dc, 0x01, 0x02, LV(op - 0x3B), POP_REG()); break;
            case 0x3F: case 0x40: case 0x41: case 0x42: { uint8_t lv = (uint8_t)(op - 0x3F); TRACK(reg_shift + lv + 1); sp--; emit_move_safe(&dc, 0x04, 0x05, LV(lv), POP_REG()); break; }
            case 0x43: case 0x44: case 0x45: case 0x46: emit_move_safe(&dc, 0x01, 0x02, LV(op - 0x43), POP_REG()); break;
            case 0x47: case 0x48: case 0x49: case 0x4A: { uint8_t lv = (uint8_t)(op - 0x47); TRACK(reg_shift + lv + 1); sp--; emit_move_safe(&dc, 0x04, 0x05, LV(lv), POP_REG()); break; }
            case 0x4B: case 0x4C: case 0x4D: case 0x4E: emit_move_safe(&dc, 0x07, 0x08, LV(op - 0x4B), POP_REG()); break;
            case 0x4F: case 0x51: case 0x54: case 0x55: case 0x56: {
                uint8_t val = POP_REG(), idx = POP_REG(), arr = POP_REG();
                dc_fmt23x(&dc, 0x4B, val, arr, idx); break;
            }
            case 0x50: case 0x52: {
                sp--; uint8_t val = POP_REG(), idx = POP_REG(), arr = POP_REG();
                dc_fmt23x(&dc, 0x4C, val, arr, idx); break;
            }
            case 0x53: { uint8_t val = POP_REG(), idx = POP_REG(), arr = POP_REG(); dc_fmt23x(&dc, 0x4D, val, arr, idx); break; }
            case 0x57: sp--; break;
            case 0x58: sp -= 2; break;
            case 0x59: { uint8_t top = REG(sp - 1); emit_move_safe(&dc, 0x07, 0x08, PUSH_REG(), top); break; }
            case 0x5C: { uint8_t t0 = REG(sp - 2); uint8_t d = PUSH_REG(); TRACK(sp_base + sp); sp++; emit_move_safe(&dc, 0x04, 0x05, d, t0); break; }
            case 0x60: case 0x64: case 0x68: case 0x6C: case 0x70:
            case 0x78: case 0x7A: case 0x7C: case 0x7E: case 0x80: case 0x82: {
                uint8_t b = POP_REG(), a = POP_REG();
                uint8_t dop = 0x90;
                if (op == 0x64) dop = 0x91; else if (op == 0x68) dop = 0x92;
                else if (op == 0x6C) dop = 0x93; else if (op == 0x70) dop = 0x94;
                else if (op == 0x7E) dop = 0x95; else if (op == 0x80) dop = 0x96;
                else if (op == 0x82) dop = 0x97; else if (op == 0x78) dop = 0x98;
                else if (op == 0x7A) dop = 0x99; else if (op == 0x7C) dop = 0x9A;
                dc_fmt23x(&dc, dop, PUSH_REG(), a, b); break;
            }
            case 0x61: case 0x65: case 0x69: case 0x6D: case 0x71: /* long binops */
            case 0x7F: case 0x81: case 0x83: {
                sp--; uint8_t b = POP_REG(); sp--; uint8_t a = POP_REG();
                uint8_t dop = 0x9B;
                if (op == 0x65) dop = 0x9C; else if (op == 0x69) dop = 0x9D;
                else if (op == 0x6D) dop = 0x9E; else if (op == 0x71) dop = 0x9F;
                else if (op == 0x7F) dop = 0xA0; else if (op == 0x81) dop = 0xA1; else if (op == 0x83) dop = 0xA2;
                dc_fmt23x(&dc, dop, PUSH_REG(), a, b); sp++; break;
            }
            case 0x79: case 0x7B: case 0x7D: { /* lshl, lshr, lushr */
                uint8_t b = POP_REG(); sp--; uint8_t a = POP_REG();
                uint8_t dop = (op == 0x79) ? 0xA3 : (op == 0x7B ? 0xA4 : 0xA5);
                dc_fmt23x(&dc, dop, PUSH_REG(), a, b); sp++; break;
            }
            case 0x62: case 0x66: case 0x6A: case 0x6E: case 0x72: { /* float binops */
                uint8_t b = POP_REG(), a = POP_REG();
                uint8_t dop = (op == 0x62) ? 0xA6 : (op == 0x66 ? 0xA7 : (op == 0x6A ? 0xA8 : (op == 0x6E ? 0xA9 : 0xAA)));
                dc_fmt23x(&dc, dop, PUSH_REG(), a, b); break;
            }
            case 0x63: case 0x67: case 0x6B: case 0x6F: case 0x73: { /* double binops */
                sp--; uint8_t b = POP_REG(); sp--; uint8_t a = POP_REG();
                uint8_t dop = (op == 0x63) ? 0xAB : (op == 0x67 ? 0xAC : (op == 0x6B ? 0xAD : (op == 0x6F ? 0xAE : 0xAF)));
                dc_fmt23x(&dc, dop, PUSH_REG(), a, b); sp++; break;
            }
            case 0x74: { uint8_t a = POP_REG(); emit_fmt12x_safe(&dc, 0x7B, PUSH_REG(), a, false, false, false); break; }
            case 0x75: { sp--; uint8_t a = POP_REG(); uint8_t d = PUSH_REG(); TRACK(sp_base + sp); sp++; emit_fmt12x_safe(&dc, 0x7D, d, a, true, true, false); break; }
            case 0x76: { uint8_t a = POP_REG(); emit_fmt12x_safe(&dc, 0x7F, PUSH_REG(), a, false, false, false); break; }
            case 0x77: { sp--; uint8_t a = POP_REG(); uint8_t d = PUSH_REG(); TRACK(sp_base + sp); sp++; emit_fmt12x_safe(&dc, 0x80, d, a, true, true, false); break; }
            case 0x84: {
                uint8_t lv = LV(c[pc++]); int8_t inc = (int8_t)c[pc++];
                dc_fmt22x(&dc, 0xD8, lv, (uint16_t)(lv | ((uint8_t)inc << 8))); break;
            }
            /* Primitive conversions */
            case 0x85: { uint8_t a = POP_REG(); uint8_t d = PUSH_REG(); TRACK(sp_base + sp); sp++; emit_fmt12x_safe(&dc, 0x81, d, a, true, false, false); break; }
            case 0x86: { uint8_t a = POP_REG(); emit_fmt12x_safe(&dc, 0x82, PUSH_REG(), a, false, false, false); break; }
            case 0x87: { uint8_t a = POP_REG(); uint8_t d = PUSH_REG(); TRACK(sp_base + sp); sp++; emit_fmt12x_safe(&dc, 0x83, d, a, true, false, false); break; }
            case 0x88: { sp--; uint8_t a = POP_REG(); emit_fmt12x_safe(&dc, 0x84, PUSH_REG(), a, false, true, false); break; }
            case 0x89: { sp--; uint8_t a = POP_REG(); emit_fmt12x_safe(&dc, 0x85, PUSH_REG(), a, false, true, false); break; }
            case 0x8A: { sp--; uint8_t a = POP_REG(); uint8_t d = PUSH_REG(); TRACK(sp_base + sp); sp++; emit_fmt12x_safe(&dc, 0x86, d, a, true, true, false); break; }
            case 0x8B: { uint8_t a = POP_REG(); emit_fmt12x_safe(&dc, 0x87, PUSH_REG(), a, false, false, false); break; }
            case 0x8C: { uint8_t a = POP_REG(); uint8_t d = PUSH_REG(); TRACK(sp_base + sp); sp++; emit_fmt12x_safe(&dc, 0x88, d, a, true, false, false); break; }
            case 0x8D: { uint8_t a = POP_REG(); uint8_t d = PUSH_REG(); TRACK(sp_base + sp); sp++; emit_fmt12x_safe(&dc, 0x89, d, a, true, false, false); break; }
            case 0x8E: { sp--; uint8_t a = POP_REG(); emit_fmt12x_safe(&dc, 0x8A, PUSH_REG(), a, false, true, false); break; }
            case 0x8F: { sp--; uint8_t a = POP_REG(); uint8_t d = PUSH_REG(); TRACK(sp_base + sp); sp++; emit_fmt12x_safe(&dc, 0x8B, d, a, true, true, false); break; }
            case 0x90: { sp--; uint8_t a = POP_REG(); emit_fmt12x_safe(&dc, 0x8C, PUSH_REG(), a, false, true, false); break; }
            case 0x91: { uint8_t a = POP_REG(); emit_fmt12x_safe(&dc, 0x8D, PUSH_REG(), a, false, false, false); break; }
            case 0x92: { uint8_t a = POP_REG(); emit_fmt12x_safe(&dc, 0x8E, PUSH_REG(), a, false, false, false); break; }
            case 0x93: { uint8_t a = POP_REG(); emit_fmt12x_safe(&dc, 0x8F, PUSH_REG(), a, false, false, false); break; }
            /* Comparisons */
            case 0x94: { sp--; uint8_t b = POP_REG(); sp--; uint8_t a = POP_REG(); dc_fmt23x(&dc, 0x31 /* cmp-long */, PUSH_REG(), a, b); break; }
            case 0x95: case 0x96: { uint8_t b = POP_REG(), a = POP_REG(); dc_fmt23x(&dc, op == 0x95 ? 0x2D : 0x2E, PUSH_REG(), a, b); break; }
            case 0x97: case 0x98: { sp--; uint8_t b = POP_REG(); sp--; uint8_t a = POP_REG(); dc_fmt23x(&dc, op == 0x97 ? 0x2F : 0x30, PUSH_REG(), a, b); break; }

            case 0xAC: case 0xAE: dc_fmt11x(&dc, 0x0F, POP_REG()); break;
            case 0xAD: case 0xAF: sp--; dc_fmt11x(&dc, 0x10, POP_REG()); break;
            case 0xB0: dc_fmt11x(&dc, 0x11, POP_REG()); break;
            case 0xB1: dc_fmt10x(&dc, 0x0E); break;
            case 0xB2: case 0xB3: case 0xB4: case 0xB5: {
                uint16_t idx = (uint16_t)((c[pc] << 8) | c[pc+1]); pc += 2;
                const char *cls, *nm, *ds; cp_ref_at(jc, idx, &cls, &nm, &ds);
                char *cd = internal_to_desc(cls);
                uint16_t fidx = (uint16_t)find_field_idx(p, cd, nm, ds); free(cd);
                bool is_obj = (ds[0] == 'L' || ds[0] == '['), is_wide = (ds[0] == 'J' || ds[0] == 'D');
                if (op == 0xB2) { dc_fmt21c(&dc, is_obj ? 0x62 : (is_wide ? 0x61 : 0x60), PUSH_REG(), fidx); if (is_wide) sp++; }
                else if (op == 0xB3) { if (is_wide) sp--; dc_fmt21c(&dc, is_obj ? 0x69 : (is_wide ? 0x68 : 0x67), POP_REG(), fidx); }
                else if (op == 0xB4) { uint8_t obj = POP_REG(); uint8_t dst = PUSH_REG(); if (is_wide) { TRACK(sp_base + sp); sp++; } emit_fmt22c_safe(&dc, is_obj ? 0x54 : (is_wide ? 0x53 : 0x52), dst, obj, fidx, true, is_obj, is_wide, true); }
                else { if (is_wide) sp--; uint8_t val = POP_REG(), obj = POP_REG(); emit_fmt22c_safe(&dc, is_obj ? 0x5B : (is_wide ? 0x5A : 0x59), val, obj, fidx, false, is_obj, is_wide, true); }
                break;
            }
            case 0xB6: case 0xB7: case 0xB8: case 0xB9: {
                uint16_t idx = (uint16_t)((c[pc] << 8) | c[pc+1]); pc += 2;
                if (op == 0xB9) pc += 2;
                const char *cls, *nm, *ds; cp_ref_at(jc, idx, &cls, &nm, &ds);
                char *cd = internal_to_desc(cls);
                uint16_t midx = (uint16_t)find_method_idx(p, cd, nm, ds); free(cd);
                int nregs = count_param_regs(ds, op == 0xB8);
                if (nregs > outs_size) outs_size = nregs;
                uint8_t args[8] = {0};
                int base = sp - nregs; if (base < 0) base = 0;
                bool need_range = (nregs > 5);
                for (int k = 0; k < nregs; k++) {
                    uint8_t ar = REG(base + k);
                    if (ar >= 16) need_range = true;
                    if (k < 5) args[k] = ar;
                }
                sp = base;
                uint8_t dop = (op == 0xB8) ? 0x71 : (op == 0xB7 ? 0x70 : (op == 0xB9 ? 0x72 : 0x6E));
                /* invokespecial on a non-<init> method of another class is a super call -> invoke-super */
                if (op == 0xB7 && strcmp(nm, "<init>") != 0 && strcmp(cls, jc->this_class) != 0) dop = 0x6F;
                /* Dalvik/ART require invoke-direct for private methods of this class (javac may emit invokevirtual) */
                if ((op == 0xB6 || op == 0xB7) && strcmp(nm, "<init>") != 0 && strcmp(cls, jc->this_class) == 0) {
                    for (int mi = 0; mi < jc->nmethods; mi++) {
                        if (strcmp(jc->methods[mi].name, nm) == 0 && strcmp(jc->methods[mi].desc, ds) == 0) {
                            if (jc->methods[mi].access_flags & 0x0002) dop = 0x70;
                            break;
                        }
                    }
                }
                if (need_range) dc_fmt3rc(&dc, (uint8_t)(dop + 6), (uint8_t)nregs, midx, REG(base));
                else dc_fmt35c(&dc, dop, nregs, args, midx);
                const char *rp = strchr(ds, ')');
                if (rp && rp[1] != 'V') {
                    bool is_obj = (rp[1] == 'L' || rp[1] == '['), is_wide = (rp[1] == 'J' || rp[1] == 'D');
                    dc_fmt11x(&dc, is_obj ? 0x0C : (is_wide ? 0x0B : 0x0A), PUSH_REG());
                    if (is_wide) sp++;
                }
                break;
            }
            case 0xBB: {
                uint16_t idx = (uint16_t)((c[pc] << 8) | c[pc+1]); pc += 2;
                char *td = internal_to_desc(cp_cls_at(jc, idx));
                uint16_t tidx = (uint16_t)find_type_idx(p, td); free(td);
                dc_fmt21c(&dc, 0x22, PUSH_REG(), tidx); break;
            }
            case 0xBC: { /* newarray */
                static const char *ATYPES[] = {"[Z","[C","[F","[D","[B","[S","[I","[J"};
                uint8_t at = c[pc++];
                const char *td = (at >= 4 && at <= 11) ? ATYPES[at - 4] : "[I";
                uint16_t tidx = (uint16_t)find_type_idx(p, td);
                uint8_t sz_r = POP_REG();
                emit_fmt22c_safe(&dc, 0x23 /* new-array */, PUSH_REG(), sz_r, tidx, true, true, false, false); break;
            }
            case 0xBD: { /* anewarray */
                uint16_t idx = (uint16_t)((c[pc] << 8) | c[pc+1]); pc += 2;
                const char *raw = cp_cls_at(jc, idx);
                size_t l = strlen(raw);
                char *arrd = d8_malloc(l + 4); snprintf(arrd, l + 4, "[L%s;", raw);
                uint16_t tidx = (uint16_t)find_type_idx(p, arrd); free(arrd);
                uint8_t sz_r = POP_REG();
                dc_fmt22c(&dc, 0x23 /* new-array */, PUSH_REG(), sz_r, tidx); break;
            }
            case 0xBE: { uint8_t arr = POP_REG(); emit_fmt12x_safe(&dc, 0x21, PUSH_REG(), arr, false, false, true); break; }
            case 0xBF: dc_fmt11x(&dc, 0x27, POP_REG()); break;
            case 0xC0: {
                uint16_t idx = (uint16_t)((c[pc] << 8) | c[pc+1]); pc += 2;
                char *td = internal_to_desc(cp_cls_at(jc, idx));
                uint16_t tidx = (uint16_t)find_type_idx(p, td); free(td);
                dc_fmt21c(&dc, 0x1F, REG(sp - 1), tidx); break;
            }
            case 0xC1: {
                uint16_t idx = (uint16_t)((c[pc] << 8) | c[pc+1]); pc += 2;
                char *td = internal_to_desc(cp_cls_at(jc, idx));
                uint16_t tidx = (uint16_t)find_type_idx(p, td); free(td);
                uint8_t obj = POP_REG();
                emit_fmt22c_safe(&dc, 0x20, PUSH_REG(), obj, tidx, true, false, false, true); break;
            }
            case 0xC2: dc_fmt11x(&dc, 0x1D /* monitor-enter */, POP_REG()); break;
            case 0xC3: dc_fmt11x(&dc, 0x1E /* monitor-exit */, POP_REG()); break;
            case 0x99: case 0x9A: case 0x9B: case 0x9C: case 0x9D: case 0x9E:
            case 0xC6: case 0xC7: {
                int16_t off = (int16_t)((c[pc] << 8) | c[pc+1]);
                int target = (pc - 1) + off; pc += 2;
                uint8_t reg = POP_REG();
                if (target >= 0 && target < clen && target_sp[target] < 0) target_sp[target] = sp;
                uint8_t dop = 0x38;
                if (op == 0x9A || op == 0xC7) dop = 0x39;
                else if (op == 0x9B) dop = 0x3A; else if (op == 0x9C) dop = 0x3B;
                else if (op == 0x9D) dop = 0x3C; else if (op == 0x9E) dop = 0x3D;
                if (nbranches < 1024) branches[nbranches++] = (DBranch){dc.len, target};
                dc_fmt21s(&dc, dop, reg, 0); break;
            }
            case 0x9F: case 0xA0: case 0xA1: case 0xA2: case 0xA3: case 0xA4:
            case 0xA5: case 0xA6: {
                int16_t off = (int16_t)((c[pc] << 8) | c[pc+1]);
                int target = (pc - 1) + off; pc += 2;
                uint8_t b = POP_REG(), a = POP_REG();
                if (target >= 0 && target < clen && target_sp[target] < 0) target_sp[target] = sp;
                uint8_t dop = 0x32;
                if (op == 0xA0 || op == 0xA6) dop = 0x33;
                else if (op == 0xA1) dop = 0x34; else if (op == 0xA2) dop = 0x35;
                else if (op == 0xA3) dop = 0x36; else if (op == 0xA4) dop = 0x37;
                if (a >= 16 || b >= 16) {
                    bool is_obj = (op == 0xA5 || op == 0xA6);
                    if (a >= 16) { emit_move_safe(&dc, is_obj ? 0x07 : 0x01, is_obj ? 0x08 : 0x02, 0, a); a = 0; }
                    if (b >= 16) { emit_move_safe(&dc, is_obj ? 0x07 : 0x01, is_obj ? 0x08 : 0x02, 1, b); b = 1; }
                }
                if (nbranches < 1024) branches[nbranches++] = (DBranch){dc.len, target};
                dc_fmt22c(&dc, dop, a, b, 0); break;
            }
            case 0xA7: {
                int16_t off = (int16_t)((c[pc] << 8) | c[pc+1]);
                int target = (pc - 1) + off; pc += 2;
                if (target >= 0 && target < clen && target_sp[target] < 0) target_sp[target] = sp;
                if (nbranches < 1024) branches[nbranches++] = (DBranch){dc.len, target};
                dc_emit(&dc, 0x29); dc_emit(&dc, 0); break;
            }
            default: dc_fmt10x(&dc, 0x00); break;
        }
        if (sp < 0) sp = 0;
        prev_uncond = (op == 0xA7 || (op >= 0xAC && op <= 0xB1) || op == 0xBF);
    }
    free(target_sp);

    for (int i = 0; i < nbranches; i++) {
        int tgt = branches[i].jvm_target;
        int dc_tgt = (tgt >= 0 && tgt < clen) ? jvm_to_dc[tgt] : dc.len - 1;
        int16_t rel = (int16_t)(dc_tgt - branches[i].dc_pos);
        dc.insns[branches[i].dc_pos + 1] = (uint16_t)rel;
    }

    int total_regs = max_reg_used + 1;
    if (total_regs < ins_size) total_regs = ins_size;
    for (int i = 0; i < nprol; i++) {
        dc.insns[prol_patch[i]] = (uint16_t)(total_regs - ins_size + prol_off[i]);
    }

    dbuf_align4(data_buf);
    uint32_t code_off = (uint32_t)data_buf->len;
    dbuf_u2(data_buf, (uint16_t)total_regs);
    dbuf_u2(data_buf, (uint16_t)ins_size);
    dbuf_u2(data_buf, (uint16_t)outs_size);
    dbuf_u2(data_buf, (uint16_t)jm->nexcs);
    dbuf_u4(data_buf, 0); /* debug_info_off */
    dbuf_u4(data_buf, (uint32_t)dc.len);
    for (int i = 0; i < dc.len; i++) dbuf_u2(data_buf, dc.insns[i]);

    if (jm->nexcs > 0) {
        if (dc.len & 1) dbuf_u2(data_buf, 0); /* padding before try_item */
        /* Build encoded catch handlers */
        DBuf handlers; dbuf_init(&handlers);
        dbuf_uleb128(&handlers, (uint32_t)jm->nexcs);
        uint32_t *h_offs = d8_malloc((size_t)jm->nexcs * sizeof(uint32_t));
        for (int e = 0; e < jm->nexcs; e++) {
            h_offs[e] = (uint32_t)handlers.len;
            int h_dc = (jm->excs[e].handler_pc < clen) ? jvm_to_dc[jm->excs[e].handler_pc] : 0;
            if (jm->excs[e].catch_type) {
                dbuf_sleb128(&handlers, 1);
                char *ed = internal_to_desc(jm->excs[e].catch_type);
                dbuf_uleb128(&handlers, find_type_idx(p, ed));
                free(ed);
                dbuf_uleb128(&handlers, (uint32_t)h_dc);
            } else {
                dbuf_sleb128(&handlers, 0);
                dbuf_uleb128(&handlers, (uint32_t)h_dc);
            }
        }
        for (int e = 0; e < jm->nexcs; e++) {
            uint32_t s_dc = (jm->excs[e].start_pc < clen) ? (uint32_t)jvm_to_dc[jm->excs[e].start_pc] : 0;
            uint32_t e_dc = (jm->excs[e].end_pc < clen) ? (uint32_t)jvm_to_dc[jm->excs[e].end_pc] : (uint32_t)dc.len;
            dbuf_u4(data_buf, s_dc);
            dbuf_u2(data_buf, (uint16_t)(e_dc > s_dc ? e_dc - s_dc : 1));
            dbuf_u2(data_buf, (uint16_t)h_offs[e]);
        }
        dbuf_bytes(data_buf, handlers.data, handlers.len);
        free(handlers.data);
        free(h_offs);
    }

    free(dc.insns);
    free(jvm_to_dc);
    return code_off;
}

static uint32_t write_type_list(DBuf *data_buf, uint32_t *idxs, int n) {
    if (n <= 0) return 0;
    dbuf_align4(data_buf);
    uint32_t off = (uint32_t)data_buf->len;
    dbuf_u4(data_buf, (uint32_t)n);
    for (int i = 0; i < n; i++) dbuf_u2(data_buf, (uint16_t)idxs[i]);
    return off;
}

static void write_encoded_member_list(DBuf *data_buf, uint32_t *idxs, uint32_t *flags, uint32_t *code_offs, int n) {
    uint32_t prev = 0;
    for (int i = 0; i < n; i++) {
        dbuf_uleb128(data_buf, idxs[i] - prev);
        prev = idxs[i];
        dbuf_uleb128(data_buf, flags[i]);
        if (code_offs) dbuf_uleb128(data_buf, code_offs[i]);
    }
}

static void build_single_dex(JvmClass **classes, int nclasses, DBuf *out_dex) {
    DexPool pool = {0};
    for (int i = 0; i < nclasses; i++) scan_class_refs(&pool, classes[i]);

    pool.s_tab = d8_calloc((size_t)(pool.nstrs ? pool.nstrs : 1), sizeof(DexStr));
    for (int i = 0; i < pool.nstrs; i++) pool.s_tab[i].s = pool.strs[i];
    qsort(pool.s_tab, (size_t)pool.nstrs, sizeof(DexStr), cmp_str);

    pool.t_tab = d8_calloc((size_t)(pool.ntypes ? pool.ntypes : 1), sizeof(DexType));
    for (int i = 0; i < pool.ntypes; i++) pool.t_tab[i].desc_str_idx = find_str_idx(&pool, pool.types[i]);
    qsort(pool.t_tab, (size_t)pool.ntypes, sizeof(DexType), cmp_type);

    pool.p_tab = d8_calloc((size_t)(pool.nprotos ? pool.nprotos : 1), sizeof(DexProto));
    for (int i = 0; i < pool.nprotos; i++) {
        pool.p_tab[i].shorty_str_idx = find_str_idx(&pool, pool.protos[i].shorty);
        pool.p_tab[i].ret_type_idx = find_type_idx(&pool, pool.protos[i].ret);
        pool.p_tab[i].nparams = pool.protos[i].np;
        pool.p_tab[i].param_type_idxs = d8_malloc((size_t)(pool.protos[i].np ? pool.protos[i].np : 1) * sizeof(uint32_t));
        for (int k = 0; k < pool.protos[i].np; k++) pool.p_tab[i].param_type_idxs[k] = find_type_idx(&pool, pool.protos[i].params[k]);
    }
    qsort(pool.p_tab, (size_t)pool.nprotos, sizeof(DexProto), cmp_proto);

    pool.f_tab = d8_calloc((size_t)(pool.nfields ? pool.nfields : 1), sizeof(DexField));
    for (int i = 0; i < pool.nfields; i++) {
        pool.f_tab[i].class_idx = (uint16_t)find_type_idx(&pool, pool.fields[i].cls);
        pool.f_tab[i].type_idx = (uint16_t)find_type_idx(&pool, pool.fields[i].type);
        pool.f_tab[i].name_idx = find_str_idx(&pool, pool.fields[i].name);
    }
    qsort(pool.f_tab, (size_t)pool.nfields, sizeof(DexField), cmp_field);

    pool.m_tab = d8_calloc((size_t)(pool.nmethods ? pool.nmethods : 1), sizeof(DexMethod));
    for (int i = 0; i < pool.nmethods; i++) {
        pool.m_tab[i].class_idx = (uint16_t)find_type_idx(&pool, pool.methods[i].cls);
        pool.m_tab[i].proto_idx = (uint16_t)find_proto_idx(&pool, pool.methods[i].desc);
        pool.m_tab[i].name_idx = find_str_idx(&pool, pool.methods[i].name);
    }
    qsort(pool.m_tab, (size_t)pool.nmethods, sizeof(DexMethod), cmp_method);

    uint32_t header_sz = 0x70;
    uint32_t string_ids_off = header_sz;
    uint32_t type_ids_off = string_ids_off + (uint32_t)pool.nstrs * 4;
    uint32_t proto_ids_off = type_ids_off + (uint32_t)pool.ntypes * 4;
    uint32_t field_ids_off = proto_ids_off + (uint32_t)pool.nprotos * 12;
    uint32_t method_ids_off = field_ids_off + (uint32_t)pool.nfields * 8;
    uint32_t class_defs_off = method_ids_off + (uint32_t)pool.nmethods * 8;
    uint32_t data_off = class_defs_off + (uint32_t)nclasses * 32;

    DBuf data_raw; dbuf_init(&data_raw);

    /* Phase 1: string_data_item (0x2002) */
    uint32_t first_str_data_off = data_off + (uint32_t)data_raw.len;
    for (int i = 0; i < pool.nstrs; i++) {
        pool.s_tab[i].data_off = data_off + (uint32_t)data_raw.len;
        const char *s = pool.s_tab[i].s;
        dbuf_uleb128(&data_raw, (uint32_t)strlen(s));
        dbuf_bytes(&data_raw, s, (int)strlen(s));
        dbuf_u1(&data_raw, 0);
    }

    /* Phase 2: type_list (0x1001) - proto params and class interfaces */
    DexClassDef *cdefs = d8_calloc((size_t)nclasses, sizeof(DexClassDef));
    int ntype_lists = 0;
    uint32_t first_type_list_off = 0;
    for (int i = 0; i < pool.nprotos; i++) {
        if (pool.p_tab[i].nparams > 0) {
            pool.p_tab[i].params_off = data_off + write_type_list(&data_raw, pool.p_tab[i].param_type_idxs, pool.p_tab[i].nparams);
            if (!first_type_list_off) first_type_list_off = pool.p_tab[i].params_off;
            ntype_lists++;
        }
    }
    for (int ci = 0; ci < nclasses; ci++) {
        JvmClass *jc = classes[ci];
        DexClassDef *cd = &cdefs[ci];
        if (jc->ninterfaces > 0) {
            cd->ninterfaces = jc->ninterfaces;
            cd->iface_type_idxs = d8_malloc((size_t)jc->ninterfaces * sizeof(uint32_t));
            for (int k = 0; k < jc->ninterfaces; k++) { char *id = internal_to_desc(jc->interfaces[k]); cd->iface_type_idxs[k] = find_type_idx(&pool, id); free(id); }
            cd->interfaces_off = data_off + write_type_list(&data_raw, cd->iface_type_idxs, cd->ninterfaces);
            if (!first_type_list_off) first_type_list_off = cd->interfaces_off;
            ntype_lists++;
        }
    }

    /* Phase 3: code_item (0x2001) */
    int ncode_items = 0;
    uint32_t first_code_item_off = 0;
    for (int ci = 0; ci < nclasses; ci++) {
        JvmClass *jc = classes[ci];
        DexClassDef *cd = &cdefs[ci];
        char *c_desc = internal_to_desc(jc->this_class);
        cd->class_idx = find_type_idx(&pool, c_desc);
        cd->access_flags = jc->access_flags & ~0x0020;
        if (jc->super_class) { char *s_desc = internal_to_desc(jc->super_class); cd->superclass_idx = find_type_idx(&pool, s_desc); free(s_desc); }
        else cd->superclass_idx = 0xFFFFFFFFU;
        cd->source_file_idx = (jc->source_file && g_d8_opts.debug) ? find_str_idx(&pool, jc->source_file) : 0xFFFFFFFFU;

        cd->sfield_idxs = d8_malloc((size_t)(jc->nfields ? jc->nfields : 1) * sizeof(uint32_t));
        cd->sfield_flags = d8_malloc((size_t)(jc->nfields ? jc->nfields : 1) * sizeof(uint32_t));
        cd->ifield_idxs = d8_malloc((size_t)(jc->nfields ? jc->nfields : 1) * sizeof(uint32_t));
        cd->ifield_flags = d8_malloc((size_t)(jc->nfields ? jc->nfields : 1) * sizeof(uint32_t));
        for (int fi = 0; fi < jc->nfields; fi++) {
            uint32_t fidx = find_field_idx(&pool, c_desc, jc->fields[fi].name, jc->fields[fi].desc);
            if (jc->fields[fi].access_flags & 0x0008) { cd->sfield_idxs[cd->nsfields] = fidx; cd->sfield_flags[cd->nsfields++] = jc->fields[fi].access_flags; }
            else { cd->ifield_idxs[cd->nifields] = fidx; cd->ifield_flags[cd->nifields++] = jc->fields[fi].access_flags; }
        }

        cd->dmethod_idxs = d8_malloc((size_t)(jc->nmethods ? jc->nmethods : 1) * sizeof(uint32_t));
        cd->dmethod_flags = d8_malloc((size_t)(jc->nmethods ? jc->nmethods : 1) * sizeof(uint32_t));
        cd->dmethod_code_off = d8_malloc((size_t)(jc->nmethods ? jc->nmethods : 1) * sizeof(uint32_t));
        cd->vmethod_idxs = d8_malloc((size_t)(jc->nmethods ? jc->nmethods : 1) * sizeof(uint32_t));
        cd->vmethod_flags = d8_malloc((size_t)(jc->nmethods ? jc->nmethods : 1) * sizeof(uint32_t));
        cd->vmethod_code_off = d8_malloc((size_t)(jc->nmethods ? jc->nmethods : 1) * sizeof(uint32_t));

        for (int mi = 0; mi < jc->nmethods; mi++) {
            JvmMethod *jm = &jc->methods[mi];
            uint32_t midx = find_method_idx(&pool, c_desc, jm->name, jm->desc);
            uint32_t rel_coff = translate_method_code(&pool, jc, jm, &data_raw);
            uint32_t abs_coff = rel_coff ? (data_off + rel_coff) : 0;
            if (abs_coff) {
                if (!first_code_item_off) first_code_item_off = abs_coff;
                ncode_items++;
            }

            bool is_direct = (jm->access_flags & (0x0008 | 0x0002)) != 0 || jm->name[0] == '<';
            uint32_t dflags = jm->access_flags;
            if (jm->name[0] == '<') dflags |= 0x10000;
            if (is_direct) { cd->dmethod_idxs[cd->ndmethods] = midx; cd->dmethod_flags[cd->ndmethods] = dflags; cd->dmethod_code_off[cd->ndmethods++] = abs_coff; }
            else { cd->vmethod_idxs[cd->nvmethods] = midx; cd->vmethod_flags[cd->nvmethods] = dflags; cd->vmethod_code_off[cd->nvmethods++] = abs_coff; }
        }
        free(c_desc);

        #define SORT_M(arr_i, arr_f, arr_c, cnt, has_c) \
            for (int a = 0; a < (cnt); a++) for (int b = a + 1; b < (cnt); b++) \
                if ((arr_i)[a] > (arr_i)[b]) { \
                    uint32_t ti = (arr_i)[a]; (arr_i)[a] = (arr_i)[b]; (arr_i)[b] = ti; \
                    uint32_t tf = (arr_f)[a]; (arr_f)[a] = (arr_f)[b]; (arr_f)[b] = tf; \
                    if (has_c) { uint32_t tc = (arr_c)[a]; (arr_c)[a] = (arr_c)[b]; (arr_c)[b] = tc; } \
                }
        SORT_M(cd->sfield_idxs, cd->sfield_flags, cd->sfield_flags, cd->nsfields, 0);
        SORT_M(cd->ifield_idxs, cd->ifield_flags, cd->ifield_flags, cd->nifields, 0);
        SORT_M(cd->dmethod_idxs, cd->dmethod_flags, cd->dmethod_code_off, cd->ndmethods, 1);
        SORT_M(cd->vmethod_idxs, cd->vmethod_flags, cd->vmethod_code_off, cd->nvmethods, 1);
    }

    /* Phase 4: class_data_item (0x2000) */
    uint32_t first_class_data_off = data_off + (uint32_t)data_raw.len;
    for (int ci = 0; ci < nclasses; ci++) {
        DexClassDef *cd = &cdefs[ci];
        cd->class_data_off = data_off + (uint32_t)data_raw.len;
        dbuf_uleb128(&data_raw, (uint32_t)cd->nsfields);
        dbuf_uleb128(&data_raw, (uint32_t)cd->nifields);
        dbuf_uleb128(&data_raw, (uint32_t)cd->ndmethods);
        dbuf_uleb128(&data_raw, (uint32_t)cd->nvmethods);
        write_encoded_member_list(&data_raw, cd->sfield_idxs, cd->sfield_flags, NULL, cd->nsfields);
        write_encoded_member_list(&data_raw, cd->ifield_idxs, cd->ifield_flags, NULL, cd->nifields);
        write_encoded_member_list(&data_raw, cd->dmethod_idxs, cd->dmethod_flags, cd->dmethod_code_off, cd->ndmethods);
        write_encoded_member_list(&data_raw, cd->vmethod_idxs, cd->vmethod_flags, cd->vmethod_code_off, cd->nvmethods);
    }

    /* Phase 5: map_list (0x1000) */
    dbuf_align4(&data_raw);
    uint32_t map_off = data_off + (uint32_t)data_raw.len;
    typedef struct { uint16_t type; uint32_t size; uint32_t off; } MapItem;
    MapItem map_items[16];
    int nm = 0;
    map_items[nm++] = (MapItem){0x0000, 1, 0};
    if (pool.nstrs > 0) map_items[nm++] = (MapItem){0x0001, (uint32_t)pool.nstrs, string_ids_off};
    if (pool.ntypes > 0) map_items[nm++] = (MapItem){0x0002, (uint32_t)pool.ntypes, type_ids_off};
    if (pool.nprotos > 0) map_items[nm++] = (MapItem){0x0003, (uint32_t)pool.nprotos, proto_ids_off};
    if (pool.nfields > 0) map_items[nm++] = (MapItem){0x0004, (uint32_t)pool.nfields, field_ids_off};
    if (pool.nmethods > 0) map_items[nm++] = (MapItem){0x0005, (uint32_t)pool.nmethods, method_ids_off};
    if (nclasses > 0) map_items[nm++] = (MapItem){0x0006, (uint32_t)nclasses, class_defs_off};
    if (pool.nstrs > 0) map_items[nm++] = (MapItem){0x2002, (uint32_t)pool.nstrs, first_str_data_off};
    if (ntype_lists > 0) map_items[nm++] = (MapItem){0x1001, (uint32_t)ntype_lists, first_type_list_off};
    if (ncode_items > 0) map_items[nm++] = (MapItem){0x2001, (uint32_t)ncode_items, first_code_item_off};
    if (nclasses > 0) map_items[nm++] = (MapItem){0x2000, (uint32_t)nclasses, first_class_data_off};
    map_items[nm++] = (MapItem){0x1000, 1, map_off};

    dbuf_u4(&data_raw, (uint32_t)nm);
    for (int i = 0; i < nm; i++) {
        dbuf_u2(&data_raw, map_items[i].type); dbuf_u2(&data_raw, 0);
        dbuf_u4(&data_raw, map_items[i].size); dbuf_u4(&data_raw, map_items[i].off);
    }
    uint32_t data_sz = (uint32_t)data_raw.len;
    uint32_t file_sz = data_off + data_sz;

    dbuf_init(out_dex);
    dbuf_bytes(out_dex, "dex\n", 4);
    dbuf_bytes(out_dex, g_d8_opts.dex_version, 3);
    dbuf_u1(out_dex, 0);
    dbuf_u4(out_dex, 0);
    for (int i = 0; i < 20; i++) dbuf_u1(out_dex, 0);
    dbuf_u4(out_dex, file_sz);
    dbuf_u4(out_dex, header_sz);
    dbuf_u4(out_dex, 0x12345678);
    dbuf_u4(out_dex, 0); dbuf_u4(out_dex, 0);
    dbuf_u4(out_dex, map_off);
    dbuf_u4(out_dex, (uint32_t)pool.nstrs); dbuf_u4(out_dex, pool.nstrs ? string_ids_off : 0);
    dbuf_u4(out_dex, (uint32_t)pool.ntypes); dbuf_u4(out_dex, pool.ntypes ? type_ids_off : 0);
    dbuf_u4(out_dex, (uint32_t)pool.nprotos); dbuf_u4(out_dex, pool.nprotos ? proto_ids_off : 0);
    dbuf_u4(out_dex, (uint32_t)pool.nfields); dbuf_u4(out_dex, pool.nfields ? field_ids_off : 0);
    dbuf_u4(out_dex, (uint32_t)pool.nmethods); dbuf_u4(out_dex, pool.nmethods ? method_ids_off : 0);
    dbuf_u4(out_dex, (uint32_t)nclasses); dbuf_u4(out_dex, nclasses ? class_defs_off : 0);
    dbuf_u4(out_dex, data_sz); dbuf_u4(out_dex, data_off);

    for (int i = 0; i < pool.nstrs; i++) dbuf_u4(out_dex, pool.s_tab[i].data_off);
    for (int i = 0; i < pool.ntypes; i++) dbuf_u4(out_dex, pool.t_tab[i].desc_str_idx);
    for (int i = 0; i < pool.nprotos; i++) {
        dbuf_u4(out_dex, pool.p_tab[i].shorty_str_idx);
        dbuf_u4(out_dex, pool.p_tab[i].ret_type_idx);
        dbuf_u4(out_dex, pool.p_tab[i].params_off);
    }
    for (int i = 0; i < pool.nfields; i++) {
        dbuf_u2(out_dex, pool.f_tab[i].class_idx); dbuf_u2(out_dex, pool.f_tab[i].type_idx); dbuf_u4(out_dex, pool.f_tab[i].name_idx);
    }
    for (int i = 0; i < pool.nmethods; i++) {
        dbuf_u2(out_dex, pool.m_tab[i].class_idx); dbuf_u2(out_dex, pool.m_tab[i].proto_idx); dbuf_u4(out_dex, pool.m_tab[i].name_idx);
    }
    for (int i = 0; i < nclasses; i++) {
        dbuf_u4(out_dex, cdefs[i].class_idx); dbuf_u4(out_dex, cdefs[i].access_flags);
        dbuf_u4(out_dex, cdefs[i].superclass_idx); dbuf_u4(out_dex, cdefs[i].interfaces_off);
        dbuf_u4(out_dex, cdefs[i].source_file_idx); dbuf_u4(out_dex, 0);
        dbuf_u4(out_dex, cdefs[i].class_data_off); dbuf_u4(out_dex, 0);
    }
    dbuf_bytes(out_dex, data_raw.data, data_raw.len);

    uint8_t sha1[20];
    compute_sha1(out_dex->data + 32, (size_t)(out_dex->len - 32), sha1);
    memcpy(out_dex->data + 12, sha1, 20);
    uint32_t csum = (uint32_t)adler32(1L, out_dex->data + 12, (uInt)(out_dex->len - 12));
    out_dex->data[8] = (uint8_t)(csum & 0xFF);
    out_dex->data[9] = (uint8_t)((csum >> 8) & 0xFF);
    out_dex->data[10] = (uint8_t)((csum >> 16) & 0xFF);
    out_dex->data[11] = (uint8_t)(csum >> 24);

    free(data_raw.data);
}

static bool write_zip_entries(const char *zip_path, const char **names, DBuf *bufs, int nentries) {
    FILE *f = fopen(zip_path, "wb");
    if (!f) { fprintf(stderr, "Error: Cannot write %s\n", zip_path); return false; }

    DBuf z; dbuf_init(&z);
    uint32_t *lfh_offs = d8_malloc((size_t)nentries * sizeof(uint32_t));
    uint32_t *crcs = d8_malloc((size_t)nentries * sizeof(uint32_t));

    for (int i = 0; i < nentries; i++) {
        lfh_offs[i] = (uint32_t)z.len;
        crcs[i] = (uint32_t)crc32(0L, bufs[i].data, (uInt)bufs[i].len);
        uint16_t nl = (uint16_t)strlen(names[i]);
        dbuf_u4(&z, 0x04034B50); dbuf_u2(&z, 20); dbuf_u2(&z, 0); dbuf_u2(&z, 0);
        dbuf_u2(&z, 0); dbuf_u2(&z, 0); dbuf_u4(&z, crcs[i]);
        dbuf_u4(&z, (uint32_t)bufs[i].len); dbuf_u4(&z, (uint32_t)bufs[i].len);
        dbuf_u2(&z, nl); dbuf_u2(&z, 0);
        dbuf_bytes(&z, names[i], nl);
        dbuf_bytes(&z, bufs[i].data, bufs[i].len);
    }

    uint32_t cd_off = (uint32_t)z.len;
    for (int i = 0; i < nentries; i++) {
        uint16_t nl = (uint16_t)strlen(names[i]);
        dbuf_u4(&z, 0x02014B50); dbuf_u2(&z, 20); dbuf_u2(&z, 20); dbuf_u2(&z, 0); dbuf_u2(&z, 0);
        dbuf_u2(&z, 0); dbuf_u2(&z, 0); dbuf_u4(&z, crcs[i]);
        dbuf_u4(&z, (uint32_t)bufs[i].len); dbuf_u4(&z, (uint32_t)bufs[i].len);
        dbuf_u2(&z, nl); dbuf_u2(&z, 0); dbuf_u2(&z, 0); dbuf_u2(&z, 0); dbuf_u2(&z, 0);
        dbuf_u4(&z, 0); dbuf_u4(&z, lfh_offs[i]);
        dbuf_bytes(&z, names[i], nl);
    }
    uint32_t cd_sz = (uint32_t)z.len - cd_off;

    dbuf_u4(&z, 0x06054B50); dbuf_u2(&z, 0); dbuf_u2(&z, 0);
    dbuf_u2(&z, (uint16_t)nentries); dbuf_u2(&z, (uint16_t)nentries);
    dbuf_u4(&z, cd_sz); dbuf_u4(&z, cd_off); dbuf_u2(&z, 0);

    fwrite(z.data, 1, (size_t)z.len, f);
    fclose(f);
    free(z.data); free(lfh_offs); free(crcs);
    return true;
}

/* ------------------------------------------------------------------ multi-dex planning */
#define DEX_REF_LIMIT 65000   /* hard format limit is 65536 ids of each kind per dex; keep a margin */

static void pool_release(DexPool *p) {
    for (int i = 0; i < p->nstrs; i++) free(p->strs[i]);
    for (int i = 0; i < p->ntypes; i++) free(p->types[i]);
    for (int i = 0; i < p->nprotos; i++) {
        free(p->protos[i].ret); free(p->protos[i].shorty);
        for (int k = 0; k < p->protos[i].np; k++) free(p->protos[i].params[k]);
        free(p->protos[i].params);
    }
    for (int i = 0; i < p->nfields; i++) { free(p->fields[i].cls); free(p->fields[i].name); free(p->fields[i].type); }
    for (int i = 0; i < p->nmethods; i++) { free(p->methods[i].cls); free(p->methods[i].name); free(p->methods[i].desc); }
    free(p->strs); free(p->types); free(p->protos); free(p->fields); free(p->methods);
    free(p->ht_strs); free(p->ht_types); free(p->ht_protos); free(p->ht_fields); free(p->ht_methods);
    memset(p, 0, sizeof(*p));
}

static int pool_over_limit(const DexPool *p) {
    return p->ntypes > DEX_REF_LIMIT || p->nmethods > DEX_REF_LIMIT ||
           p->nfields > DEX_REF_LIMIT || p->nprotos > DEX_REF_LIMIT;
}

static int cls_find(const int *ht, int cap, JvmClass **cl, const char *name) {
    if (!name) return -1;
    uint32_t m = (uint32_t)(cap - 1), ix = d8_fnv1a(name) & m;
    while (ht[ix] != -1) {
        if (strcmp(cl[ht[ix]]->this_class, name) == 0) return ht[ix];
        ix = (ix + 1) & m;
    }
    return -1;
}

static void topo_visit(int i, JvmClass **cl, const int *ht, int cap, char *state, JvmClass **out, int *nout) {
    if (state[i]) return;
    state[i] = 1;
    int j = cls_find(ht, cap, cl, cl[i]->super_class);
    if (j >= 0) topo_visit(j, cl, ht, cap, state, out, nout);
    for (int k = 0; k < cl[i]->ninterfaces; k++) {
        j = cls_find(ht, cap, cl, cl[i]->interfaces[k]);
        if (j >= 0) topo_visit(j, cl, ht, cap, state, out, nout);
    }
    out[(*nout)++] = cl[i];
}

/* Drops duplicate classes (first definition wins, like d8) and orders the rest so that a class's
 * superclass/interfaces always precede it (ART rejects dex files whose class_defs are not ordered). */
static JvmClass **dedupe_and_order(JvmClass **in, int n, int *out_n) {
    int cap = 16; while (cap < n * 2 + 2) cap <<= 1;
    int *ht = d8_malloc((size_t)cap * sizeof(int));
    for (int i = 0; i < cap; i++) ht[i] = -1;
    JvmClass **uniq = d8_malloc((size_t)(n ? n : 1) * sizeof(JvmClass *));
    int nu = 0;
    for (int i = 0; i < n; i++) {
        if (!in[i]->this_class) continue;
        if (cls_find(ht, cap, uniq, in[i]->this_class) >= 0) continue;
        uniq[nu] = in[i];
        uint32_t m = (uint32_t)(cap - 1), ix = d8_fnv1a(in[i]->this_class) & m;
        while (ht[ix] != -1) ix = (ix + 1) & m;
        ht[ix] = nu++;
    }
    char *state = d8_calloc((size_t)(nu ? nu : 1), 1);
    JvmClass **out = d8_malloc((size_t)(nu ? nu : 1) * sizeof(JvmClass *));
    int no = 0;
    for (int i = 0; i < nu; i++) topo_visit(i, uniq, ht, cap, state, out, &no);
    free(state); free(ht); free(uniq);
    *out_n = no;
    return out;
}

bool write_dex_output(JvmClass **classes_in, int nclasses_in) {
    int nclasses = 0;
    JvmClass **classes = dedupe_and_order(classes_in, nclasses_in, &nclasses);
    const char *outp = g_d8_opts.output_path;
    size_t ol = strlen(outp);
    bool is_zip = (ol > 4 && (strcmp(outp + ol - 4, ".jar") == 0 || strcmp(outp + ol - 4, ".zip") == 0));

    if (g_d8_opts.file_per_class) {
        if (!is_zip) mkdir(outp, 0755);
        DBuf *bufs = d8_malloc((size_t)nclasses * sizeof(DBuf));
        const char **names = d8_malloc((size_t)nclasses * sizeof(char *));
        for (int i = 0; i < nclasses; i++) {
            build_single_dex(&classes[i], 1, &bufs[i]);
            char nm[512]; snprintf(nm, sizeof(nm), "%s.dex", classes[i]->this_class);
            for (char *p = nm; *p; p++) if (*p == '/') *p = '_';
            names[i] = d8_strdup(nm);
            if (!is_zip) {
                char fp[1024]; snprintf(fp, sizeof(fp), "%s/%s", outp, names[i]);
                FILE *f = fopen(fp, "wb");
                if (f) { fwrite(bufs[i].data, 1, (size_t)bufs[i].len, f); fclose(f); }
            }
        }
        if (is_zip) write_zip_entries(outp, names, bufs, nclasses);
        for (int i = 0; i < nclasses; i++) { free(bufs[i].data); free((void *)names[i]); }
        free(bufs); free(names);
        return true;
    }

    /* Single DEX or Multi-DEX: split by id limits (types/methods/fields/protos), not by class count */
    int *starts = d8_malloc((size_t)(nclasses + 2) * sizeof(int));
    int ndex = 0;
    {
        DexPool cp; memset(&cp, 0, sizeof(cp));
        int start = 0;
        for (int i = 0; i < nclasses; i++) {
            scan_class_refs(&cp, classes[i]);
            if (pool_over_limit(&cp) && i > start) {
                starts[ndex++] = start;
                pool_release(&cp);
                start = i;
                scan_class_refs(&cp, classes[i]);
            }
        }
        starts[ndex++] = start;
        pool_release(&cp);
        if (g_d8_opts.multi_dex && ndex == 1 && nclasses > 1) { /* --multi-dex asked for: keep at least two files */
            starts[ndex++] = (nclasses + 1) / 2;
        }
        starts[ndex] = nclasses;
    }
    DBuf *bufs = d8_malloc((size_t)ndex * sizeof(DBuf));
    const char **names = d8_malloc((size_t)ndex * sizeof(char *));
    if (!is_zip) mkdir(outp, 0755);

    for (int d = 0; d < ndex; d++) {
        int start = starts[d];
        int cnt = starts[d + 1] - start;
        build_single_dex(classes + start, cnt, &bufs[d]);
        char nm[64];
        if (d == 0) snprintf(nm, sizeof(nm), "classes.dex");
        else snprintf(nm, sizeof(nm), "classes%d.dex", d + 1);
        names[d] = d8_strdup(nm);
        if (!is_zip) {
            char fp[1024]; snprintf(fp, sizeof(fp), "%s/%s", outp, names[d]);
            FILE *f = fopen(fp, "wb");
            if (!f) { fprintf(stderr, "Error: Cannot write %s\n", fp); return false; }
            fwrite(bufs[d].data, 1, (size_t)bufs[d].len, f);
            fclose(f);
        }
    }
    free(starts);
    if (is_zip) write_zip_entries(outp, names, bufs, ndex);
    for (int d = 0; d < ndex; d++) { free(bufs[d].data); free((void *)names[d]); }
    free(bufs); free(names);
    return true;
}
