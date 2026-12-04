#include "aapt2.h"
#include <ctype.h>

typedef struct { const char *name; uint32_t id; } AndroidAttr;

static const AndroidAttr ANDROID_ATTRS[] = {
    {"theme", 0x01010000}, {"label", 0x01010001}, {"icon", 0x01010002},
    {"name", 0x01010003}, {"manageSpaceActivity", 0x01010004}, {"allowClearUserData", 0x01010005},
    {"permission", 0x01010006}, {"readPermission", 0x01010007}, {"writePermission", 0x01010008},
    {"protectionLevel", 0x01010009}, {"permissionGroup", 0x0101000a}, {"sharedUserId", 0x0101000b},
    {"hasCode", 0x0101000c}, {"persistent", 0x0101000d}, {"enabled", 0x0101000e},
    {"debuggable", 0x0101000f}, {"exported", 0x01010010}, {"process", 0x01010011},
    {"taskAffinity", 0x01010012}, {"multiprocess", 0x01010013}, {"finishOnTaskLaunch", 0x01010014},
    {"clearTaskOnLaunch", 0x01010015}, {"stateNotNeeded", 0x01010016}, {"excludeFromRecents", 0x01010017},
    {"authorities", 0x01010018}, {"syncable", 0x01010019}, {"initOrder", 0x0101001a},
    {"grantUriPermissions", 0x0101001b}, {"priority", 0x0101001c}, {"launchMode", 0x0101001d},
    {"screenOrientation", 0x0101001e}, {"configChanges", 0x0101001f}, {"description", 0x01010020},
    {"targetPackage", 0x01010021}, {"handleProfiling", 0x01010022}, {"functionalTest", 0x01010023},
    {"value", 0x01010024}, {"resource", 0x01010025}, {"mimeType", 0x01010026},
    {"scheme", 0x01010027}, {"host", 0x01010028}, {"port", 0x01010029},
    {"path", 0x0101002a}, {"pathPrefix", 0x0101002b}, {"pathPattern", 0x0101002c},
    {"textSize", 0x01010095}, {"textStyle", 0x01010097}, {"textColor", 0x01010098},
    {"orientation", 0x010100c4}, {"id", 0x010100d0}, {"tag", 0x010100d1},
    {"background", 0x010100d4}, {"padding", 0x010100d5}, {"paddingLeft", 0x010100d6},
    {"paddingTop", 0x010100d7}, {"paddingRight", 0x010100d8}, {"paddingBottom", 0x010100d9},
    {"visibility", 0x010100dc}, {"clickable", 0x010100e5}, {"gravity", 0x010100af},
    {"layout_gravity", 0x010100b3}, {"layout_width", 0x010100f4}, {"layout_height", 0x010100f5},
    {"layout_margin", 0x010100f6}, {"layout_marginLeft", 0x010100f7}, {"layout_marginTop", 0x010100f8},
    {"layout_marginRight", 0x010100f9}, {"layout_marginBottom", 0x010100fa},
    {"horizontalSpacing", 0x01010114}, {"verticalSpacing", 0x01010115}, {"stretchMode", 0x01010116},
    {"columnWidth", 0x01010117}, {"numColumns", 0x01010118},
    {"src", 0x01010119}, {"text", 0x0101014f}, {"hint", 0x01010150},
    {"layout_weight", 0x01010181}, {"minSdkVersion", 0x0101020c}, {"versionCode", 0x0101021b},
    {"versionName", 0x0101021c}, {"targetSdkVersion", 0x01010270}, {"allowBackup", 0x01010280},
    {"supportsRtl", 0x010103af}, {"roundIcon", 0x0101052c}, {"compileSdkVersion", 0x01010572},
    {NULL, 0}
};

uint32_t lookup_android_attr_id(const char *name) {
    for (int i = 0; ANDROID_ATTRS[i].name; i++) {
        if (strcmp(ANDROID_ATTRS[i].name, name) == 0) return ANDROID_ATTRS[i].id;
    }
    return 0;
}

uint32_t lookup_res_id(ResItem *items, int nitems, const char *ref) {
    if (!ref || ref[0] != '@' || !items) return 0;
    const char *p = ref + 1;
    if (*p == '+') p++;
    const char *sl = strchr(p, '/');
    if (!sl) return 0;
    size_t tlen = (size_t)(sl - p);
    const char *nm = sl + 1;
    for (int i = 0; i < nitems; i++) {
        if (strlen(items[i].type) == tlen && strncmp(items[i].type, p, tlen) == 0 &&
            strcmp(items[i].name, nm) == 0) {
            return items[i].res_id;
        }
    }
    return 0;
}

/* --- XML Parser --- */
static void skip_ws(const char **pp) {
    const char *p = *pp;
    while (*p) {
        if (isspace((unsigned char)*p)) { p++; continue; }
        if (strncmp(p, "<!--", 4) == 0) {
            const char *e = strstr(p + 4, "-->");
            p = e ? e + 3 : p + strlen(p);
            continue;
        }
        if (strncmp(p, "<?", 2) == 0) {
            const char *e = strstr(p + 2, "?>");
            p = e ? e + 2 : p + strlen(p);
            continue;
        }
        break;
    }
    *pp = p;
}

static XmlNode *parse_elem(const char **pp) {
    skip_ws(pp);
    const char *p = *pp;
    if (*p != '<' || p[1] == '/') return NULL;
    p++;
    const char *nstart = p;
    while (*p && !isspace((unsigned char)*p) && *p != '>' && *p != '/') p++;
    XmlNode *node = a2_calloc(1, sizeof(XmlNode));
    node->name = a2_strndup(nstart, (size_t)(p - nstart));

    int acap = 4;
    node->attrs = a2_malloc((size_t)acap * sizeof(XmlAttr));

    while (*p) {
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '>' || (*p == '/' && p[1] == '>')) break;
        const char *ks = p;
        while (*p && *p != '=' && !isspace((unsigned char)*p) && *p != '>') p++;
        char *raw_k = a2_strndup(ks, (size_t)(p - ks));
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '=') p++;
        while (*p && isspace((unsigned char)*p)) p++;
        char *val = a2_strdup("");
        if (*p == '"' || *p == '\'') {
            char q = *p++;
            const char *vs = p;
            while (*p && *p != q) p++;
            free(val);
            val = a2_strndup(vs, (size_t)(p - vs));
            if (*p == q) p++;
        }
        if (node->nattrs >= acap) { acap *= 2; node->attrs = a2_realloc(node->attrs, (size_t)acap * sizeof(XmlAttr)); }
        char *colon = strchr(raw_k, ':');
        if (colon) {
            *colon = '\0';
            node->attrs[node->nattrs].ns = a2_strdup(raw_k);
            node->attrs[node->nattrs].name = a2_strdup(colon + 1);
            free(raw_k);
        } else {
            node->attrs[node->nattrs].ns = NULL;
            node->attrs[node->nattrs].name = raw_k;
        }
        node->attrs[node->nattrs].value = val;
        node->nattrs++;
    }

    if (*p == '/' && p[1] == '>') { *pp = p + 2; return node; }
    if (*p == '>') p++;

    int ccap = 4;
    node->children = a2_malloc((size_t)ccap * sizeof(XmlNode *));
    while (*p) {
        const char *tstart = p;
        while (*p && *p != '<') p++;
        if (p > tstart) {
            const char *a = tstart, *b = p;
            while (a < b && isspace((unsigned char)*a)) a++;
            while (b > a && isspace((unsigned char)*(b - 1))) b--;
            if (b > a && !node->text) node->text = a2_strndup(a, (size_t)(b - a));
        }
        if (!*p) break;
        if (strncmp(p, "<!--", 4) == 0) {
            const char *e = strstr(p + 4, "-->");
            p = e ? e + 3 : p + strlen(p);
            continue;
        }
        if (p[1] == '/') {
            const char *e = strchr(p, '>');
            p = e ? e + 1 : p + strlen(p);
            break;
        }
        XmlNode *child = parse_elem(&p);
        if (child) {
            if (node->nchildren >= ccap) { ccap *= 2; node->children = a2_realloc(node->children, (size_t)ccap * sizeof(XmlNode *)); }
            node->children[node->nchildren++] = child;
        } else {
            p++;
        }
    }
    *pp = p;
    return node;
}

XmlNode *xml_parse(const char *src) {
    const char *p = src;
    return parse_elem(&p);
}

void xml_free(XmlNode *n) {
    if (!n) return;
    free(n->name); free(n->text);
    for (int i = 0; i < n->nattrs; i++) { free(n->attrs[i].ns); free(n->attrs[i].name); free(n->attrs[i].value); }
    free(n->attrs);
    for (int i = 0; i < n->nchildren; i++) xml_free(n->children[i]);
    free(n->children);
    free(n);
}

const char *xml_get_attr(XmlNode *n, const char *name) {
    for (int i = 0; i < n->nattrs; i++) {
        if (strcmp(n->attrs[i].name, name) == 0) return n->attrs[i].value;
    }
    return NULL;
}

void collect_ids_from_xml(XmlNode *n, ResItem **items, int *nitems, int *cap) {
    if (!n) return;
    for (int i = 0; i < n->nattrs; i++) {
        const char *v = n->attrs[i].value;
        if (v && strncmp(v, "@+id/", 5) == 0) {
            const char *idname = v + 5;
            bool exists = false;
            for (int k = 0; k < *nitems; k++) {
                if (strcmp((*items)[k].type, "id") == 0 && strcmp((*items)[k].name, idname) == 0) {
                    exists = true; break;
                }
            }
            if (!exists) {
                if (*nitems >= *cap) { *cap *= 2; *items = a2_realloc(*items, (size_t)(*cap) * sizeof(ResItem)); }
                ResItem *it = &(*items)[(*nitems)++];
                memset(it, 0, sizeof(ResItem));
                it->type = a2_strdup("id");
                it->name = a2_strdup(idname);
                it->value = a2_strdup("");
                it->config = a2_strdup("");
            }
        }
    }
    for (int i = 0; i < n->nchildren; i++) collect_ids_from_xml(n->children[i], items, nitems, cap);
}

/* --- String Pool Builder (UTF-8) --- */
typedef struct { char **strs; int count; int cap; } StrPool;

static int sp_add(StrPool *sp, const char *s) {
    if (!s) return -1;
    for (int i = 0; i < sp->count; i++) if (strcmp(sp->strs[i], s) == 0) return i;
    if (sp->count >= sp->cap) { sp->cap = sp->cap ? sp->cap * 2 : 64; sp->strs = a2_realloc(sp->strs, (size_t)sp->cap * sizeof(char *)); }
    sp->strs[sp->count++] = a2_strdup(s);
    return sp->count - 1;
}

static void write_str_pool(StrPool *sp, ABuf *out) {
    ABuf sdata; abuf_init(&sdata);
    uint32_t *offs = a2_malloc((size_t)(sp->count ? sp->count : 1) * sizeof(uint32_t));
    for (int i = 0; i < sp->count; i++) {
        offs[i] = (uint32_t)sdata.len;
        size_t l = strlen(sp->strs[i]);
        if (l < 0x80) abuf_u1(&sdata, (uint8_t)l);
        else { abuf_u1(&sdata, (uint8_t)(0x80 | (l >> 8))); abuf_u1(&sdata, (uint8_t)(l & 0xFF)); }
        if (l < 0x80) abuf_u1(&sdata, (uint8_t)l);
        else { abuf_u1(&sdata, (uint8_t)(0x80 | (l >> 8))); abuf_u1(&sdata, (uint8_t)(l & 0xFF)); }
        abuf_bytes(&sdata, sp->strs[i], (int)l);
        abuf_u1(&sdata, 0);
    }
    abuf_align4(&sdata);
    uint32_t hdr_sz = 28, strings_start = hdr_sz + (uint32_t)sp->count * 4;
    abuf_u2(out, 0x0001); abuf_u2(out, (uint16_t)hdr_sz);
    abuf_u4(out, strings_start + (uint32_t)sdata.len);
    abuf_u4(out, (uint32_t)sp->count); abuf_u4(out, 0); abuf_u4(out, 0x00000100);
    abuf_u4(out, strings_start); abuf_u4(out, 0);
    for (int i = 0; i < sp->count; i++) abuf_u4(out, offs[i]);
    abuf_bytes(out, sdata.data, sdata.len);
    free(offs); free(sdata.data);
}

static const char *ANDROID_NS = "http://schemas.android.com/apk/res/android";

static void collect_mapped_attrs(XmlNode *n, StrPool *sp, uint32_t *res_map, int *nmap) {
    for (int i = 0; i < n->nattrs; i++) {
        if (n->attrs[i].ns && strcmp(n->attrs[i].ns, "android") == 0) {
            uint32_t aid = lookup_android_attr_id(n->attrs[i].name);
            if (aid != 0) {
                int prev = sp->count;
                int idx = sp_add(sp, n->attrs[i].name);
                if (idx == prev && *nmap < 256) res_map[(*nmap)++] = aid;
            }
        }
    }
    for (int i = 0; i < n->nchildren; i++) collect_mapped_attrs(n->children[i], sp, res_map, nmap);
}

static void collect_xml_strings(XmlNode *n, StrPool *sp) {
    sp_add(sp, n->name);
    for (int i = 0; i < n->nattrs; i++) {
        if (n->attrs[i].ns && strcmp(n->attrs[i].ns, "xmlns") == 0) continue;
        if (n->attrs[i].ns && strcmp(n->attrs[i].ns, "android") == 0) sp_add(sp, ANDROID_NS);
        sp_add(sp, n->attrs[i].name);
        sp_add(sp, n->attrs[i].value);
    }
    for (int i = 0; i < n->nchildren; i++) collect_xml_strings(n->children[i], sp);
}

static bool parse_dim(const char *v, uint32_t *out_data) {
    char *end = NULL;
    long val = strtol(v, &end, 10);
    if (!end || end == v) return false;
    int unit = -1;
    if (strcmp(end, "px") == 0) unit = 0;
    else if (strcmp(end, "dp") == 0 || strcmp(end, "dip") == 0) unit = 1;
    else if (strcmp(end, "sp") == 0) unit = 2;
    else if (strcmp(end, "pt") == 0) unit = 3;
    else if (strcmp(end, "in") == 0) unit = 4;
    else if (strcmp(end, "mm") == 0) unit = 5;
    if (unit < 0) return false;
    *out_data = ((uint32_t)val << 8) | (uint32_t)unit;
    return true;
}

static void encode_attr_val(const char *v, uint32_t val_idx, ResItem *items, int nitems,
                            uint8_t *out_type, uint32_t *out_data, uint32_t *out_raw) {
    *out_raw = val_idx;
    if (v && v[0] == '@') {
        uint32_t rid = lookup_res_id(items, nitems, v);
        if (rid != 0) {
            *out_type = 0x01; /* TYPE_REFERENCE */
            *out_data = rid;
            *out_raw = 0xFFFFFFFFU;
            return;
        }
    }
    if (strcmp(v, "match_parent") == 0 || strcmp(v, "fill_parent") == 0) {
        *out_type = 0x10; *out_data = 0xFFFFFFFFU; return;
    }
    if (strcmp(v, "wrap_content") == 0) {
        *out_type = 0x10; *out_data = 0xFFFFFFFEU; return;
    }
    if (strcmp(v, "vertical") == 0) { *out_type = 0x10; *out_data = 1; return; }
    if (strcmp(v, "horizontal") == 0) { *out_type = 0x10; *out_data = 0; return; }
    if (strcmp(v, "standard") == 0) { *out_type = 0x10; *out_data = 0; return; }
    if (strcmp(v, "singleTop") == 0) { *out_type = 0x10; *out_data = 1; return; }
    if (strcmp(v, "singleTask") == 0) { *out_type = 0x10; *out_data = 2; return; }
    if (strcmp(v, "singleInstance") == 0) { *out_type = 0x10; *out_data = 3; return; }
    if (strcmp(v, "unspecified") == 0) { *out_type = 0x10; *out_data = 0xFFFFFFFFU; return; }
    if (strcmp(v, "landscape") == 0) { *out_type = 0x10; *out_data = 0; return; }
    if (strcmp(v, "portrait") == 0) { *out_type = 0x10; *out_data = 1; return; }
    if (strcmp(v, "bold") == 0) { *out_type = 0x11; *out_data = 1; return; }
    if (strcmp(v, "italic") == 0) { *out_type = 0x11; *out_data = 2; return; }
    if (strcmp(v, "center") == 0) { *out_type = 0x11; *out_data = 0x11; return; }
    if (strcmp(v, "columnWidth") == 0) { *out_type = 0x10; *out_data = 2; return; }
    uint32_t dim_d = 0;
    if (parse_dim(v, &dim_d)) { *out_type = 0x05; *out_data = dim_d; return; }
    if (strcmp(v, "true") == 0 || strcmp(v, "false") == 0) {
        *out_type = 0x12; *out_data = strcmp(v, "true") == 0 ? 0xFFFFFFFFU : 0; return;
    }
    if (v[0] == '#' && (strlen(v) == 7 || strlen(v) == 9)) {
        uint32_t c = (uint32_t)strtoul(v + 1, NULL, 16);
        if (strlen(v) == 7) { c |= 0xFF000000U; *out_type = 0x1D; }
        else *out_type = 0x1C;
        *out_data = c; return;
    }
    if (v[0] && isdigit((unsigned char)v[0]) && strspn(v, "0123456789") == strlen(v)) {
        *out_type = 0x10; *out_data = (uint32_t)strtoul(v, NULL, 10); return;
    }
    *out_type = 0x03; *out_data = val_idx;
}

static void emit_axml_node(XmlNode *n, StrPool *sp, ResItem *items, int nitems, ABuf *out) {
    int nat = 0;
    for (int i = 0; i < n->nattrs; i++) {
        if (!(n->attrs[i].ns && strcmp(n->attrs[i].ns, "xmlns") == 0)) nat++;
    }
    uint32_t node_sz = 16 + 20 + (uint32_t)nat * 20;
    abuf_u2(out, 0x0102); abuf_u2(out, 16); abuf_u4(out, node_sz);
    abuf_u4(out, 1); abuf_u4(out, 0xFFFFFFFFU);
    abuf_u4(out, 0xFFFFFFFFU);
    abuf_u4(out, (uint32_t)sp_add(sp, n->name));
    abuf_u2(out, 20); abuf_u2(out, 20); abuf_u2(out, (uint16_t)nat);
    abuf_u2(out, 0); abuf_u2(out, 0); abuf_u2(out, 0);

    for (int i = 0; i < n->nattrs; i++) {
        if (n->attrs[i].ns && strcmp(n->attrs[i].ns, "xmlns") == 0) continue;
        uint32_t ns_idx = (n->attrs[i].ns && strcmp(n->attrs[i].ns, "android") == 0)
                          ? (uint32_t)sp_add(sp, ANDROID_NS) : 0xFFFFFFFFU;
        uint32_t nm_idx = (uint32_t)sp_add(sp, n->attrs[i].name);
        uint32_t val_idx = (uint32_t)sp_add(sp, n->attrs[i].value);
        uint8_t vt = 0x03; uint32_t vd = val_idx, vr = val_idx;
        encode_attr_val(n->attrs[i].value, val_idx, items, nitems, &vt, &vd, &vr);
        abuf_u4(out, ns_idx); abuf_u4(out, nm_idx); abuf_u4(out, vr);
        abuf_u2(out, 8); abuf_u1(out, 0); abuf_u1(out, vt); abuf_u4(out, vd);
    }

    for (int i = 0; i < n->nchildren; i++) emit_axml_node(n->children[i], sp, items, nitems, out);

    abuf_u2(out, 0x0103); abuf_u2(out, 16); abuf_u4(out, 24);
    abuf_u4(out, 1); abuf_u4(out, 0xFFFFFFFFU);
    abuf_u4(out, 0xFFFFFFFFU); abuf_u4(out, (uint32_t)sp_add(sp, n->name));
}

static uint32_t attr_sort_key(const XmlAttr *a) {
    if (a->ns && strcmp(a->ns, "android") == 0) {
        uint32_t id = lookup_android_attr_id(a->name);
        if (id) return id;
    }
    return 0xFFFFFFFFU;
}

/* Like real aapt2: attributes are emitted sorted by resource id (attrs without an id go last). */
static void sort_attrs(XmlNode *n) {
    for (int i = 1; i < n->nattrs; i++) {
        XmlAttr cur = n->attrs[i];
        uint32_t k = attr_sort_key(&cur);
        int j = i - 1;
        while (j >= 0 && attr_sort_key(&n->attrs[j]) > k) { n->attrs[j + 1] = n->attrs[j]; j--; }
        n->attrs[j + 1] = cur;
    }
    for (int i = 0; i < n->nchildren; i++) sort_attrs(n->children[i]);
}

/* add an attribute to the manifest root when it is missing (like real aapt2 --custom-package/--version-*) */
static void set_root_attr(XmlNode *root, const char *ns, const char *name, const char *val) {
    for (int i = 0; i < root->nattrs; i++)
        if (strcmp(root->attrs[i].name, name) == 0 &&
            ((!ns && !root->attrs[i].ns) || (ns && root->attrs[i].ns && strcmp(ns, root->attrs[i].ns) == 0))) {
            free(root->attrs[i].value); root->attrs[i].value = a2_strdup(val); return;
        }
    root->attrs = a2_realloc(root->attrs, (size_t)(root->nattrs + 1) * sizeof(XmlAttr));
    root->attrs[root->nattrs].ns = ns ? a2_strdup(ns) : NULL;
    root->attrs[root->nattrs].name = a2_strdup(name);
    root->attrs[root->nattrs].value = a2_strdup(val);
    root->nattrs++;
}

bool encode_axml(XmlNode *root, ResItem *items, int nitems,
                 const char *pkg_override, const char *min_sdk,
                 const char *target_sdk, const char *ver_code, const char *ver_name, ABuf *out) {
    if (!root) return false;
    if (pkg_override) set_root_attr(root, NULL, "package", pkg_override);
    if (ver_code) set_root_attr(root, "android", "versionCode", ver_code);
    if (ver_name) set_root_attr(root, "android", "versionName", ver_name);
    sort_attrs(root);
    if (pkg_override) {
        for (int i = 0; i < root->nattrs; i++)
            if (strcmp(root->attrs[i].name, "package") == 0) { free(root->attrs[i].value); root->attrs[i].value = a2_strdup(pkg_override); }
    }
    if (ver_code) {
        for (int i = 0; i < root->nattrs; i++)
            if (strcmp(root->attrs[i].name, "versionCode") == 0) { free(root->attrs[i].value); root->attrs[i].value = a2_strdup(ver_code); }
    }
    if (ver_name) {
        for (int i = 0; i < root->nattrs; i++)
            if (strcmp(root->attrs[i].name, "versionName") == 0) { free(root->attrs[i].value); root->attrs[i].value = a2_strdup(ver_name); }
    }
    if (min_sdk || target_sdk) {
        XmlNode *us = NULL;
        for (int c = 0; c < root->nchildren; c++)
            if (strcmp(root->children[c]->name, "uses-sdk") == 0) { us = root->children[c]; break; }
        if (!us) { /* real aapt2 injects <uses-sdk> when the manifest has none */
            us = a2_malloc(sizeof(XmlNode));
            memset(us, 0, sizeof(*us));
            us->name = a2_strdup("uses-sdk");
            root->children = a2_realloc(root->children, (size_t)(root->nchildren + 1) * sizeof(XmlNode *));
            memmove(root->children + 1, root->children, (size_t)root->nchildren * sizeof(XmlNode *));
            root->children[0] = us;
            root->nchildren++;
        }
        if (min_sdk) set_root_attr(us, "android", "minSdkVersion", min_sdk);
        if (target_sdk) set_root_attr(us, "android", "targetSdkVersion", target_sdk);
    }

    StrPool sp = {0};
    uint32_t res_map[256]; int nmap = 0;
    /* Put mapped android:* attributes at indices 0..nmap-1 so RES_XML_RESOURCE_MAP_TYPE matches 1:1 */
    collect_mapped_attrs(root, &sp, res_map, &nmap);
    sp_add(&sp, "android");
    sp_add(&sp, ANDROID_NS);
    collect_xml_strings(root, &sp);

    abuf_init(out);
    abuf_u2(out, 0x0003); abuf_u2(out, 8);
    int sz_pos = out->len; abuf_u4(out, 0);

    write_str_pool(&sp, out);

    if (nmap > 0) {
        abuf_u2(out, 0x0180); /* RES_XML_RESOURCE_MAP_TYPE */
        abuf_u2(out, 8);
        abuf_u4(out, 8 + (uint32_t)nmap * 4);
        for (int i = 0; i < nmap; i++) abuf_u4(out, res_map[i]);
    }

    abuf_u2(out, 0x0100); abuf_u2(out, 16); abuf_u4(out, 24);
    abuf_u4(out, 1); abuf_u4(out, 0xFFFFFFFFU);
    abuf_u4(out, (uint32_t)sp_add(&sp, "android"));
    abuf_u4(out, (uint32_t)sp_add(&sp, ANDROID_NS));

    emit_axml_node(root, &sp, items, nitems, out);

    abuf_u2(out, 0x0101); abuf_u2(out, 16); abuf_u4(out, 24);
    abuf_u4(out, 1); abuf_u4(out, 0xFFFFFFFFU);
    abuf_u4(out, (uint32_t)sp_add(&sp, "android"));
    abuf_u4(out, (uint32_t)sp_add(&sp, ANDROID_NS));

    abuf_patch_u4(out, sz_pos, (uint32_t)out->len);
    for (int i = 0; i < sp.count; i++) free(sp.strs[i]);
    free(sp.strs);
    return true;
}

static uint16_t r16(const uint8_t *b) { return (uint16_t)(b[0] | (b[1] << 8)); }
static uint32_t r32(const uint8_t *b) { return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24); }

static char **parse_str_pool(const uint8_t *buf, int pos, uint16_t hdr, uint32_t csz, int *out_n) {
    int nstrs = (int)r32(buf + pos + 8);
    uint32_t flags = r32(buf + pos + 16), sstart = r32(buf + pos + 20);
    char **strs = a2_calloc((size_t)(nstrs ? nstrs : 1), sizeof(char *));
    for (int i = 0; i < nstrs; i++) {
        uint32_t off = r32(buf + pos + hdr + i * 4);
        int sp = pos + (int)sstart + (int)off;
        if (sp >= pos + (int)csz) continue;
        if (flags & 0x100) {
            sp += (buf[sp] & 0x80) ? 2 : 1;
            int bl = (buf[sp] & 0x80) ? (((buf[sp] & 0x7F) << 8) | buf[sp+1]) : buf[sp];
            sp += (buf[sp] & 0x80) ? 2 : 1;
            strs[i] = a2_strndup((const char *)(buf + sp), (size_t)bl);
        } else {
            int cl = r16(buf + sp); sp += 2;
            char *tmp = a2_malloc((size_t)cl + 1);
            for (int k = 0; k < cl; k++) tmp[k] = (char)r16(buf + sp + k * 2);
            tmp[cl] = '\0'; strs[i] = tmp;
        }
    }
    *out_n = nstrs;
    return strs;
}

void dump_axml_tree(const uint8_t *buf, int len) {
    if (len < 8 || r16(buf) != 0x0003) return;
    int pos = 8;
    char **strs = NULL; int nstrs = 0;
    uint32_t rmap[256]; int nmap = 0;
    int indent = 0;

    while (pos + 8 <= len) {
        uint16_t type = r16(buf + pos), hdr = r16(buf + pos + 2);
        uint32_t csz = r32(buf + pos + 4);
        if (csz < 8 || pos + (int)csz > len) break;
        if (type == 0x0001 && pos + 28 <= len) {
            strs = parse_str_pool(buf, pos, hdr, csz, &nstrs);
        } else if (type == 0x0180) {
            nmap = ((int)csz - 8) / 4;
            for (int i = 0; i < nmap && i < 256; i++) rmap[i] = r32(buf + pos + 8 + i * 4);
        } else if (type == 0x0102 && pos + 36 <= len) {
            uint32_t name_idx = r32(buf + pos + 20);
            uint16_t nattr = r16(buf + pos + 28);
            for (int k = 0; k < indent; k++) printf("  ");
            printf("E: %s\n", (name_idx < (uint32_t)nstrs && strs[name_idx]) ? strs[name_idx] : "?");
            indent++;
            for (int a = 0; a < nattr; a++) {
                int ap = pos + 36 + a * 20;
                if (ap + 20 > pos + (int)csz) break;
                uint32_t an_idx = r32(buf + ap + 4), av_idx = r32(buf + ap + 8);
                uint8_t vtype = buf[ap + 15]; uint32_t vdata = r32(buf + ap + 16);
                for (int k = 0; k < indent; k++) printf("  ");
                const char *an = (an_idx < (uint32_t)nstrs && strs[an_idx]) ? strs[an_idx] : "?";
                if (an_idx < (uint32_t)nmap) printf("A: android:%s(0x%08x)=", an, rmap[an_idx]);
                else printf("A: %s=", an);
                if (vtype == 0x01) printf("@0x%08x\n", vdata);
                else if (vtype == 0x03 && av_idx < (uint32_t)nstrs && strs[av_idx]) printf("\"%s\"\n", strs[av_idx]);
                else if (vtype == 0x10) printf("%d\n", (int32_t)vdata);
                else if (vtype == 0x12) printf("%s\n", vdata ? "true" : "false");
                else printf("0x%x\n", vdata);
            }
        } else if (type == 0x0103) {
            if (indent > 0) indent--;
        }
        pos += (int)csz;
    }
    for (int i = 0; i < nstrs; i++) free(strs[i]);
    free(strs);
}

void dump_axml_badging(const uint8_t *buf, int len, int mode) {
    if (len < 8 || r16(buf) != 0x0003) return;
    int pos = 8;
    char **strs = NULL; int nstrs = 0;
    while (pos + 8 <= len) {
        uint16_t type = r16(buf + pos), hdr = r16(buf + pos + 2);
        uint32_t csz = r32(buf + pos + 4);
        if (csz < 8 || pos + (int)csz > len) break;
        if (type == 0x0001 && pos + 28 <= len) {
            strs = parse_str_pool(buf, pos, hdr, csz, &nstrs);
        } else if (type == 0x0102 && pos + 36 <= len) {
            uint32_t name_idx = r32(buf + pos + 20);
            const char *ename = (name_idx < (uint32_t)nstrs && strs[name_idx]) ? strs[name_idx] : "";
            uint16_t nattr = r16(buf + pos + 28);
            const char *pkg = NULL, *vc = NULL, *vn = NULL;
            char vc_buf[32], min_buf[32], tgt_buf[32];
            const char *min_s = NULL, *tgt_s = NULL, *perm = NULL;
            for (int a = 0; a < nattr; a++) {
                int ap = pos + 36 + a * 20;
                uint32_t an_idx = r32(buf + ap + 4), av_idx = r32(buf + ap + 8);
                uint8_t vtype = buf[ap + 15]; uint32_t vdata = r32(buf + ap + 16);
                const char *an = (an_idx < (uint32_t)nstrs && strs[an_idx]) ? strs[an_idx] : "";
                const char *sv = (vtype == 0x03 && av_idx < (uint32_t)nstrs) ? strs[av_idx] : NULL;
                if (strcmp(an, "package") == 0 && sv) pkg = sv;
                else if (strcmp(an, "versionCode") == 0) {
                    if (sv) vc = sv; else { snprintf(vc_buf, sizeof(vc_buf), "%u", vdata); vc = vc_buf; }
                } else if (strcmp(an, "versionName") == 0 && sv) vn = sv;
                else if (strcmp(an, "minSdkVersion") == 0) {
                    if (sv) min_s = sv; else { snprintf(min_buf, sizeof(min_buf), "%u", vdata); min_s = min_buf; }
                } else if (strcmp(an, "targetSdkVersion") == 0) {
                    if (sv) tgt_s = sv; else { snprintf(tgt_buf, sizeof(tgt_buf), "%u", vdata); tgt_s = tgt_buf; }
                } else if (strcmp(an, "name") == 0 && sv) perm = sv;
            }
            if (strcmp(ename, "manifest") == 0) {
                if (mode == 1 && pkg) { printf("%s\n", pkg); break; }
                if (mode == 0 && pkg) printf("package: name='%s' versionCode='%s' versionName='%s'\n", pkg, vc ? vc : "", vn ? vn : "");
            } else if (mode == 0 && strcmp(ename, "uses-sdk") == 0) {
                if (min_s) printf("sdkVersion:'%s'\n", min_s);
                if (tgt_s) printf("targetSdkVersion:'%s'\n", tgt_s);
            } else if ((mode == 0 || mode == 2) && strcmp(ename, "uses-permission") == 0 && perm) {
                printf("uses-permission: name='%s'\n", perm);
            }
        }
        pos += (int)csz;
    }
    for (int i = 0; i < nstrs; i++) free(strs[i]);
    free(strs);
}
