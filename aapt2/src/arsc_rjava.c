#include "aapt2.h"
#include <zlib.h>
#include <sys/stat.h>
#include <dirent.h>
#include <ctype.h>

static void mkdir_p(const char *path) {
    char tmp[1024]; snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') { *p = '\0'; mkdir(tmp, 0755); *p = '/'; }
    }
    mkdir(tmp, 0755);
}

static char *read_file(const char *path, int *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    char *b = a2_malloc((size_t)(sz > 0 ? sz : 1) + 1);
    size_t rd = fread(b, 1, (size_t)sz, f);
    b[rd] = '\0'; fclose(f);
    if (out_len) *out_len = (int)rd;
    return b;
}

static uint16_t le16(const uint8_t *b) { return (uint16_t)(b[0] | (b[1] << 8)); }
static uint32_t le32(const uint8_t *b) {
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

typedef struct { char *name; ABuf data; } ZipEntry;

static bool write_zip_file(const char *path, ZipEntry *entries, int n) {
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "aapt2 E: cannot write %s\n", path); return false; }
    ABuf z; abuf_init(&z);
    uint32_t *offs = a2_malloc((size_t)(n ? n : 1) * sizeof(uint32_t));
    uint32_t *crcs = a2_malloc((size_t)(n ? n : 1) * sizeof(uint32_t));
    for (int i = 0; i < n; i++) {
        offs[i] = (uint32_t)z.len;
        crcs[i] = (uint32_t)crc32(0L, entries[i].data.data, (uInt)entries[i].data.len);
        uint16_t nl = (uint16_t)strlen(entries[i].name);
        abuf_u4(&z, 0x04034B50); abuf_u2(&z, 20); abuf_u2(&z, 0); abuf_u2(&z, 0);
        abuf_u2(&z, 0); abuf_u2(&z, 0); abuf_u4(&z, crcs[i]);
        abuf_u4(&z, (uint32_t)entries[i].data.len); abuf_u4(&z, (uint32_t)entries[i].data.len);
        abuf_u2(&z, nl); abuf_u2(&z, 0);
        abuf_bytes(&z, entries[i].name, nl);
        abuf_bytes(&z, entries[i].data.data, entries[i].data.len);
    }
    uint32_t cd_off = (uint32_t)z.len;
    for (int i = 0; i < n; i++) {
        uint16_t nl = (uint16_t)strlen(entries[i].name);
        abuf_u4(&z, 0x02014B50); abuf_u2(&z, 20); abuf_u2(&z, 20); abuf_u2(&z, 0); abuf_u2(&z, 0);
        abuf_u2(&z, 0); abuf_u2(&z, 0); abuf_u4(&z, crcs[i]);
        abuf_u4(&z, (uint32_t)entries[i].data.len); abuf_u4(&z, (uint32_t)entries[i].data.len);
        abuf_u2(&z, nl); abuf_u2(&z, 0); abuf_u2(&z, 0); abuf_u2(&z, 0); abuf_u2(&z, 0);
        abuf_u4(&z, 0); abuf_u4(&z, offs[i]);
        abuf_bytes(&z, entries[i].name, nl);
    }
    uint32_t cd_sz = (uint32_t)z.len - cd_off;
    abuf_u4(&z, 0x06054B50); abuf_u2(&z, 0); abuf_u2(&z, 0);
    abuf_u2(&z, (uint16_t)n); abuf_u2(&z, (uint16_t)n);
    abuf_u4(&z, cd_sz); abuf_u4(&z, cd_off); abuf_u2(&z, 0);
    fwrite(z.data, 1, (size_t)z.len, f);
    fclose(f);
    free(z.data); free(offs); free(crcs);
    return true;
}

static bool extract_zip_entry(const uint8_t *buf, int sz, const char *target, uint8_t **out_data, int *out_len) {
    int eocd = -1;
    for (int i = sz - 22; i >= 0 && i >= sz - 65557; i--) {
        if (buf[i] == 0x50 && buf[i+1] == 0x4B && buf[i+2] == 0x05 && buf[i+3] == 0x06) { eocd = i; break; }
    }
    if (eocd < 0) return false;
    uint16_t nent = le16(buf + eocd + 10);
    int pos = (int)le32(buf + eocd + 16);
    for (uint16_t i = 0; i < nent && pos + 46 <= sz; i++) {
        if (le32(buf + pos) != 0x02014B50) break;
        uint16_t method = le16(buf + pos + 10);
        uint32_t csz = le32(buf + pos + 20), usz = le32(buf + pos + 24);
        uint16_t fnl = le16(buf + pos + 28), exl = le16(buf + pos + 30), cml = le16(buf + pos + 32);
        uint32_t lfh = le32(buf + pos + 42);
        char *fn = a2_strndup((const char *)(buf + pos + 46), fnl);
        pos += 46 + fnl + exl + cml;
        if (strcmp(fn, target) == 0 && (int)lfh + 30 <= sz) {
            int doff = (int)lfh + 30 + le16(buf + lfh + 26) + le16(buf + lfh + 28);
            uint8_t *raw = a2_malloc(usz ? usz : 1);
            bool ok = false;
            if (method == 0) { memcpy(raw, buf + doff, usz); ok = true; }
            else if (method == 8) {
                z_stream zs; memset(&zs, 0, sizeof(zs));
                zs.next_in = (Bytef *)(buf + doff); zs.avail_in = csz;
                zs.next_out = raw; zs.avail_out = usz;
                if (inflateInit2(&zs, -MAX_WBITS) == Z_OK) {
                    ok = (inflate(&zs, Z_FINISH) == Z_STREAM_END);
                    inflateEnd(&zs);
                }
            }
            free(fn);
            if (ok) { *out_data = raw; *out_len = (int)usz; return true; }
            free(raw);
            return false;
        }
        free(fn);
    }
    return false;
}

static void write_flat_str(ABuf *b, const char *s) {
    uint16_t l = (uint16_t)strlen(s);
    abuf_u2(b, l);
    abuf_bytes(b, s, l);
}

static bool compile_single_res_file(const char *path, const char *type_dir, const char *base_name,
                                    ZipEntry **outs, int *nouts, int *cap) {
    int flen = 0;
    char *raw = read_file(path, &flen);
    if (!raw) { fprintf(stderr, "aapt2 E: cannot read %s\n", path); return false; }

    const char *dash = strchr(type_dir, '-');
    const char *qual = dash ? dash + 1 : "";

    ABuf flat; abuf_init(&flat);
    abuf_bytes(&flat, "AAPT", 4);
    abuf_u4(&flat, 3); /* version 3: supports qualifiers & raw XML for link-time ID resolution */

    char flat_name[512];
    if (strncmp(type_dir, "values", 6) == 0) {
        abuf_u1(&flat, 1); /* kind = values */
        write_flat_str(&flat, qual);
        XmlNode *root = xml_parse(raw);
        int cnt_pos = flat.len; abuf_u4(&flat, 0);
        int cnt = 0;
        if (root) {
            for (int i = 0; i < root->nchildren; i++) {
                XmlNode *ch = root->children[i];
                const char *rname = xml_get_attr(ch, "name");
                if (!rname) continue;
                const char *rtype = ch->name;
                if (strcmp(rtype, "item") == 0) {
                    const char *tattr = xml_get_attr(ch, "type");
                    if (tattr) rtype = tattr;
                }
                if (strcmp(rtype, "string-array") == 0 || strcmp(rtype, "integer-array") == 0) rtype = "array";
                write_flat_str(&flat, rtype);
                write_flat_str(&flat, rname);
                write_flat_str(&flat, ch->text ? ch->text : "");
                cnt++;
            }
            xml_free(root);
        }
        abuf_patch_u4(&flat, cnt_pos, (uint32_t)cnt);
        snprintf(flat_name, sizeof(flat_name), "%s_%s.arsc.flat", type_dir, base_name);
    } else {
        abuf_u1(&flat, 2); /* kind = file */
        write_flat_str(&flat, qual);
        char tclean[128]; snprintf(tclean, sizeof(tclean), "%s", type_dir);
        char *d2 = strchr(tclean, '-'); if (d2) *d2 = '\0';
        const char *dot = strrchr(base_name, '.');
        char rname[256];
        if (dot) snprintf(rname, sizeof(rname), "%.*s", (int)(dot - base_name), base_name);
        else snprintf(rname, sizeof(rname), "%s", base_name);

        char apk_path[512]; snprintf(apk_path, sizeof(apk_path), "res/%s/%s", type_dir, base_name);
        write_flat_str(&flat, tclean);
        write_flat_str(&flat, rname);
        write_flat_str(&flat, apk_path);
        abuf_u4(&flat, (uint32_t)flen);
        abuf_bytes(&flat, raw, flen);
        snprintf(flat_name, sizeof(flat_name), "%s_%s.flat", type_dir, base_name);
    }

    free(raw);
    if (*nouts >= *cap) { *cap *= 2; *outs = a2_realloc(*outs, (size_t)(*cap) * sizeof(ZipEntry)); }
    (*outs)[*nouts].name = a2_strdup(flat_name);
    (*outs)[*nouts].data = flat;
    (*nouts)++;
    return true;
}

int cmd_compile(int argc, char **argv) {
    const char *out_path = ".", *dir_in = NULL;
    const char *files[1024]; int nfiles = 0;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) out_path = argv[++i];
        else if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) dir_in = argv[++i];
        else if (strcmp(argv[i], "--legacy") == 0 || strcmp(argv[i], "--no-crunch") == 0 ||
                 strcmp(argv[i], "--pseudo-localize") == 0 || strcmp(argv[i], "-v") == 0) {}
        else if (argv[i][0] == '-') { fprintf(stderr, "aapt2 E: unknown option '%s'\n", argv[i]); return 1; }
        else if (nfiles < 1024) files[nfiles++] = argv[i];
    }

    int cap = 32, nouts = 0;
    ZipEntry *outs = a2_malloc((size_t)cap * sizeof(ZipEntry));

    if (dir_in) {
        DIR *d = opendir(dir_in);
        if (!d) { fprintf(stderr, "aapt2 E: cannot open dir %s\n", dir_in); return 1; }
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            char sub[1024]; snprintf(sub, sizeof(sub), "%s/%s", dir_in, de->d_name);
            DIR *sd = opendir(sub);
            if (!sd) continue;
            struct dirent *sde;
            while ((sde = readdir(sd)) != NULL) {
                if (sde->d_name[0] == '.') continue;
                char fpath[1024]; snprintf(fpath, sizeof(fpath), "%s/%s", sub, sde->d_name);
                compile_single_res_file(fpath, de->d_name, sde->d_name, &outs, &nouts, &cap);
            }
            closedir(sd);
        }
        closedir(d);
    }

    for (int i = 0; i < nfiles; i++) {
        const char *p = files[i], *sl = strrchr(p, '/'), *base = sl ? sl + 1 : p;
        char tdir[128] = "raw";
        if (sl && sl > p) {
            const char *p2 = sl - 1;
            while (p2 > p && *p2 != '/') p2--;
            if (*p2 == '/') p2++;
            snprintf(tdir, sizeof(tdir), "%.*s", (int)(sl - p2), p2);
        }
        compile_single_res_file(p, tdir, base, &outs, &nouts, &cap);
    }

    size_t ol = strlen(out_path);
    bool is_zip = (ol > 4 && strcmp(out_path + ol - 4, ".zip") == 0) ||
                  (ol > 6 && strcmp(out_path + ol - 6, ".flata") == 0);
    if (is_zip) write_zip_file(out_path, outs, nouts);
    else {
        mkdir_p(out_path);
        for (int i = 0; i < nouts; i++) {
            char fp[1024]; snprintf(fp, sizeof(fp), "%s/%s", out_path, outs[i].name);
            FILE *f = fopen(fp, "wb");
            if (f) { fwrite(outs[i].data.data, 1, (size_t)outs[i].data.len, f); fclose(f); }
        }
    }
    return 0;
}

static void parse_flat_bytes(const uint8_t *b, int len, ResItem **items, int *nitems, int *cap) {
    if (len < 9 || memcmp(b, "AAPT", 4) != 0) return;
    int pos = 8;
    uint8_t kind = b[pos++];
    #define RD_STR(dst) do { uint16_t l = le16(b + pos); pos += 2; dst = a2_strndup((const char *)(b + pos), l); pos += l; } while(0)
    char *qual = NULL;
    RD_STR(qual);
    if (kind == 1) {
        uint32_t cnt = le32(b + pos); pos += 4;
        for (uint32_t i = 0; i < cnt && pos < len; i++) {
            if (*nitems >= *cap) { *cap *= 2; *items = a2_realloc(*items, (size_t)(*cap) * sizeof(ResItem)); }
            ResItem *it = &(*items)[(*nitems)++];
            memset(it, 0, sizeof(ResItem));
            it->config = a2_strdup(qual);
            RD_STR(it->type); RD_STR(it->name); RD_STR(it->value);
            it->is_file = false;
        }
    } else if (kind == 2) {
        if (*nitems >= *cap) { *cap *= 2; *items = a2_realloc(*items, (size_t)(*cap) * sizeof(ResItem)); }
        ResItem *it = &(*items)[(*nitems)++];
        memset(it, 0, sizeof(ResItem));
        it->config = a2_strdup(qual);
        RD_STR(it->type); RD_STR(it->name); RD_STR(it->value);
        uint32_t rlen = le32(b + pos); pos += 4;
        it->raw_len = (int)rlen;
        it->raw_bytes = a2_malloc(rlen ? rlen : 1);
        memcpy(it->raw_bytes, b + pos, rlen);
        it->is_file = true;
    }
    free(qual);
}

static void write_arsc_str_pool(char **strs, int count, ABuf *out) {
    ABuf sdata; abuf_init(&sdata);
    uint32_t *offs = a2_malloc((size_t)(count ? count : 1) * sizeof(uint32_t));
    for (int i = 0; i < count; i++) {
        offs[i] = (uint32_t)sdata.len;
        size_t l = strlen(strs[i]);
        if (l < 0x80) abuf_u1(&sdata, (uint8_t)l);
        else { abuf_u1(&sdata, (uint8_t)(0x80 | (l >> 8))); abuf_u1(&sdata, (uint8_t)(l & 0xFF)); }
        if (l < 0x80) abuf_u1(&sdata, (uint8_t)l);
        else { abuf_u1(&sdata, (uint8_t)(0x80 | (l >> 8))); abuf_u1(&sdata, (uint8_t)(l & 0xFF)); }
        abuf_bytes(&sdata, strs[i], (int)l);
        abuf_u1(&sdata, 0);
    }
    abuf_align4(&sdata);
    uint32_t hdr = 28, start = hdr + (uint32_t)count * 4;
    abuf_u2(out, 0x0001); abuf_u2(out, (uint16_t)hdr);
    abuf_u4(out, start + (uint32_t)sdata.len);
    abuf_u4(out, (uint32_t)count); abuf_u4(out, 0); abuf_u4(out, 0x00000100);
    abuf_u4(out, start); abuf_u4(out, 0);
    for (int i = 0; i < count; i++) abuf_u4(out, offs[i]);
    abuf_bytes(out, sdata.data, sdata.len);
    free(offs); free(sdata.data);
}

static uint32_t fnv1a_str(const char *s) {
    uint32_t h = 2166136261u;
    for (; *s; s++) { h ^= (uint8_t)*s; h *= 16777619u; }
    return h;
}

typedef struct {
    char **arr;
    int n;
    int cap;
    int *ht;
    int hcap;
} StrSet;

static void strset_rehash(StrSet *ss, int new_hcap) {
    free(ss->ht);
    ss->hcap = new_hcap;
    ss->ht = a2_malloc((size_t)new_hcap * sizeof(int));
    for (int i = 0; i < new_hcap; i++) ss->ht[i] = -1;
    uint32_t mask = (uint32_t)(new_hcap - 1);
    for (int i = 0; i < ss->n; i++) {
        uint32_t idx = fnv1a_str(ss->arr[i]) & mask;
        while (ss->ht[idx] != -1) idx = (idx + 1) & mask;
        ss->ht[idx] = i;
    }
}

static int strset_add(StrSet *ss, const char *s) {
    if (!ss->ht || (ss->n + 1) * 2 >= ss->hcap) {
        strset_rehash(ss, ss->hcap ? ss->hcap * 2 : 256);
    }
    uint32_t mask = (uint32_t)(ss->hcap - 1);
    uint32_t idx = fnv1a_str(s) & mask;
    while (ss->ht[idx] != -1) {
        int ei = ss->ht[idx];
        if (strcmp(ss->arr[ei], s) == 0) return ei;
        idx = (idx + 1) & mask;
    }
    if (ss->n >= ss->cap) {
        ss->cap = ss->cap ? ss->cap * 2 : 128;
        ss->arr = a2_realloc(ss->arr, (size_t)ss->cap * sizeof(char *));
    }
    int pos = ss->n++;
    ss->arr[pos] = a2_strdup(s);
    ss->ht[idx] = pos;
    return pos;
}

static void strset_free(StrSet *ss) {
    for (int i = 0; i < ss->n; i++) free(ss->arr[i]);
    free(ss->arr);
    free(ss->ht);
    memset(ss, 0, sizeof(*ss));
}

static void sanitize_java_ident(const char *raw, char *out, size_t sz) {
    if (!raw || !raw[0]) { snprintf(out, sz, "_empty"); return; }
    size_t pos = 0;
    if (isdigit((unsigned char)raw[0]) && pos + 1 < sz) out[pos++] = '_';
    for (const char *p = raw; *p && pos + 1 < sz; p++) {
        unsigned char c = (unsigned char)*p;
        if (isalnum(c) || c == '_' || c == '$') out[pos++] = (char)c;
        else out[pos++] = '_';
    }
    out[pos] = '\0';
    static const char *kws[] = {
        "abstract","assert","boolean","break","byte","case","catch","char","class","const",
        "continue","default","do","double","else","enum","extends","final","finally","float",
        "for","goto","if","implements","import","instanceof","int","interface","long","native",
        "new","null","package","private","protected","public","return","short","static",
        "strictfp","super","switch","synchronized","this","throw","throws","transient","true",
        "false","try","void","volatile","while", NULL
    };
    for (int i = 0; kws[i]; i++) {
        if (strcmp(out, kws[i]) == 0) {
            if (strlen(out) + 2 < sz) {
                memmove(out + 1, out, strlen(out) + 1);
                out[0] = '_';
            }
            break;
        }
    }
}



static void assign_resource_ids(ResItem *items, int nitems, char ***out_types, int *out_ntypes) {
    StrSet tset = {0};
    for (int i = 0; i < nitems; i++) strset_add(&tset, items[i].type);
    for (int t = 0; t < tset.n; t++) {
        StrSet seen = {0};
        for (int i = 0; i < nitems; i++) {
            if (strcmp(items[i].type, tset.arr[t]) == 0) {
                int eidx = strset_add(&seen, items[i].name);
                items[i].res_id = 0x7f000000U | ((uint32_t)(t + 1) << 16) | (uint32_t)eidx;
            }
        }
        strset_free(&seen);
    }
    *out_types = tset.arr;
    *out_ntypes = tset.n;
    free(tset.ht);
}

static void encode_res_value_ss(ResItem *it, ResItem *all, int nall, StrSet *gstrs,
                                uint8_t *out_type, uint32_t *out_data) {
    const char *v = it->value;
    if (strcmp(it->type, "color") == 0 && v[0] == '#') {
        uint32_t c = (uint32_t)strtoul(v + 1, NULL, 16);
        if (strlen(v) == 7) { c |= 0xFF000000U; *out_type = 0x1D; }
        else *out_type = 0x1C;
        *out_data = c; return;
    }
    if (strcmp(it->type, "bool") == 0) {
        *out_type = 0x12; *out_data = (strcmp(v, "true") == 0) ? 0xFFFFFFFFU : 0; return;
    }
    if (strcmp(it->type, "integer") == 0 && v[0]) {
        *out_type = 0x10; *out_data = (uint32_t)strtoul(v, NULL, 10); return;
    }
    if (v[0] == '@') {
        uint32_t rid = lookup_res_id(all, nall, v);
        if (rid != 0) { *out_type = 0x01; *out_data = rid; return; }
    }
    *out_type = 0x03;
    *out_data = (uint32_t)strset_add(gstrs, v);
}

static void build_arsc(const char *pkg_name, ResItem *items, int nitems,
                       char **types, int ntypes, ABuf *out) {
    StrSet keys_ss = {0}, gstrs_ss = {0};

    for (int i = 0; i < nitems; i++) {
        strset_add(&keys_ss, items[i].name);
        uint8_t vt; uint32_t vd;
        encode_res_value_ss(&items[i], items, nitems, &gstrs_ss, &vt, &vd);
    }

    ABuf pkg; abuf_init(&pkg);
    abuf_u2(&pkg, 0x0200); abuf_u2(&pkg, 288);
    int pkg_sz_pos = pkg.len; abuf_u4(&pkg, 0);
    abuf_u4(&pkg, 0x7f);
    for (int i = 0; i < 128; i++) abuf_u2(&pkg, (i < (int)strlen(pkg_name)) ? (uint8_t)pkg_name[i] : 0);
    int type_str_off_pos = pkg.len; abuf_u4(&pkg, 288);
    abuf_u4(&pkg, (uint32_t)ntypes);
    int key_str_off_pos = pkg.len; abuf_u4(&pkg, 0);
    abuf_u4(&pkg, (uint32_t)keys_ss.n);
    abuf_u4(&pkg, 0);

    abuf_patch_u4(&pkg, type_str_off_pos, (uint32_t)pkg.len);
    write_arsc_str_pool(types, ntypes, &pkg);
    abuf_patch_u4(&pkg, key_str_off_pos, (uint32_t)pkg.len);
    write_arsc_str_pool(keys_ss.arr, keys_ss.n, &pkg);

    for (int t = 0; t < ntypes; t++) {
        StrSet tnames_ss = {0}, cfgs_ss = {0};
        for (int i = 0; i < nitems; i++) {
            if (strcmp(items[i].type, types[t]) == 0) {
                strset_add(&tnames_ss, items[i].name);
                strset_add(&cfgs_ss, items[i].config ? items[i].config : "");
            }
        }
        abuf_u2(&pkg, 0x0202); abuf_u2(&pkg, 16); int ecnt = tnames_ss.n, ncfgs = cfgs_ss.n; char **tnames = tnames_ss.arr, **cfgs = cfgs_ss.arr;
        abuf_u4(&pkg, 16 + (uint32_t)ecnt * 4);
        abuf_u1(&pkg, (uint8_t)(t + 1)); abuf_u1(&pkg, 0); abuf_u2(&pkg, 0);
        abuf_u4(&pkg, (uint32_t)ecnt);
        for (int k = 0; k < ecnt; k++) abuf_u4(&pkg, 0);

        for (int c = 0; c < ncfgs; c++) {
            int present = 0;
            for (int e = 0; e < ecnt; e++) {
                for (int i = 0; i < nitems; i++) {
                    if (strcmp(items[i].type, types[t]) == 0 &&
                        strcmp(items[i].name, tnames[e]) == 0 &&
                        strcmp(items[i].config ? items[i].config : "", cfgs[c]) == 0) {
                        present++; break;
                    }
                }
            }
            uint32_t thdr = 84, estart = thdr + (uint32_t)ecnt * 4;
            abuf_u2(&pkg, 0x0201); abuf_u2(&pkg, (uint16_t)thdr);
            abuf_u4(&pkg, estart + (uint32_t)present * 16);
            abuf_u1(&pkg, (uint8_t)(t + 1)); abuf_u1(&pkg, 0); abuf_u2(&pkg, 0);
            abuf_u4(&pkg, (uint32_t)ecnt); abuf_u4(&pkg, estart);

            /* ResTable_config (64 bytes): density is at offset 14 (uint16_t) */
            uint16_t density = 0;
            if (strcmp(cfgs[c], "ldpi") == 0) density = 120;
            else if (strcmp(cfgs[c], "mdpi") == 0) density = 160;
            else if (strcmp(cfgs[c], "hdpi") == 0) density = 240;
            else if (strcmp(cfgs[c], "xhdpi") == 0) density = 320;
            else if (strcmp(cfgs[c], "xxhdpi") == 0) density = 480;
            else if (strcmp(cfgs[c], "xxxhdpi") == 0) density = 640;

            uint8_t cfg_bytes[64]; memset(cfg_bytes, 0, 64);
            cfg_bytes[0] = 64;
            /* ResTable_config: size(4) imsi(4) locale(4) then screenType = orientation(1) touchscreen(1) density(2) */
            cfg_bytes[14] = (uint8_t)(density & 0xFF);
            cfg_bytes[15] = (uint8_t)(density >> 8);
            abuf_bytes(&pkg, cfg_bytes, 64);

            int cur_off = 0;
            for (int e = 0; e < ecnt; e++) {
                int found = -1;
                for (int i = 0; i < nitems; i++) {
                    if (strcmp(items[i].type, types[t]) == 0 &&
                        strcmp(items[i].name, tnames[e]) == 0 &&
                        strcmp(items[i].config ? items[i].config : "", cfgs[c]) == 0) {
                        found = i; break;
                    }
                }
                if (found >= 0) { abuf_u4(&pkg, (uint32_t)cur_off); cur_off += 16; }
                else abuf_u4(&pkg, 0xFFFFFFFFU);
            }
            for (int e = 0; e < ecnt; e++) {
                for (int i = 0; i < nitems; i++) {
                    if (strcmp(items[i].type, types[t]) == 0 &&
                        strcmp(items[i].name, tnames[e]) == 0 &&
                        strcmp(items[i].config ? items[i].config : "", cfgs[c]) == 0) {
                        int kidx = strset_add(&keys_ss, items[i].name);
                        uint8_t vt = 0x03; uint32_t vd = 0;
                        encode_res_value_ss(&items[i], items, nitems, &gstrs_ss, &vt, &vd);
                        abuf_u2(&pkg, 8); abuf_u2(&pkg, 0); abuf_u4(&pkg, (uint32_t)kidx);
                        abuf_u2(&pkg, 8); abuf_u1(&pkg, 0); abuf_u1(&pkg, vt); abuf_u4(&pkg, vd);
                        break;
                    }
                }
            }
        }
        strset_free(&tnames_ss); strset_free(&cfgs_ss);
    }
    abuf_patch_u4(&pkg, pkg_sz_pos, (uint32_t)pkg.len);

    abuf_init(out);
    abuf_u2(out, 0x0002); abuf_u2(out, 12);
    int tot_pos = out->len; abuf_u4(out, 0);
    abuf_u4(out, 1);
    write_arsc_str_pool(gstrs_ss.arr, gstrs_ss.n, out);
    strset_free(&keys_ss); strset_free(&gstrs_ss);
    abuf_bytes(out, pkg.data, pkg.len);
    abuf_patch_u4(out, tot_pos, (uint32_t)out->len);
    free(pkg.data);
}

static void add_assets_dir(const char *base_dir, const char *rel_prefix, ZipEntry **zents, int *nz, int *zcap) {
    DIR *d = opendir(base_dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char full[1024], rel[1024];
        snprintf(full, sizeof(full), "%s/%s", base_dir, de->d_name);
        snprintf(rel, sizeof(rel), "%s/%s", rel_prefix, de->d_name);
        struct stat st;
        if (stat(full, &st) == 0 && S_ISDIR(st.st_mode)) {
            add_assets_dir(full, rel, zents, nz, zcap);
        } else {
            int fl = 0; char *fb = read_file(full, &fl);
            if (fb) {
                if (*nz >= *zcap) { *zcap *= 2; *zents = a2_realloc(*zents, (size_t)(*zcap) * sizeof(ZipEntry)); }
                (*zents)[*nz].name = a2_strdup(rel);
                abuf_init(&(*zents)[*nz].data);
                abuf_bytes(&(*zents)[*nz].data, fb, fl);
                (*nz)++; free(fb);
            }
        }
    }
    closedir(d);
}

int cmd_link(int argc, char **argv) {
    const char *manifest_path = NULL, *out_apk = "out.apk", *java_dir = NULL;
    const char *r_txt_path = NULL, *proguard_path = NULL, *assets_dir = NULL, *pkg_override = NULL;
    const char *min_sdk = NULL, *target_sdk = NULL, *ver_code = NULL, *ver_name = NULL;
    const char *inputs[1024]; int ninputs = 0;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--manifest") == 0 && i + 1 < argc) manifest_path = argv[++i];
        else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) out_apk = argv[++i];
        else if (strcmp(argv[i], "--java") == 0 && i + 1 < argc) java_dir = argv[++i];
        else if (strcmp(argv[i], "--output-text-symbols") == 0 && i + 1 < argc) r_txt_path = argv[++i];
        else if ((strcmp(argv[i], "--proguard") == 0 || strcmp(argv[i], "--proguard-minimal-keep-rules") == 0) && i + 1 < argc) proguard_path = argv[++i];
        else if (strcmp(argv[i], "-A") == 0 && i + 1 < argc) assets_dir = argv[++i];
        else if ((strcmp(argv[i], "--rename-manifest-package") == 0 || strcmp(argv[i], "--custom-package") == 0) && i + 1 < argc) pkg_override = argv[++i];
        else if (strcmp(argv[i], "--min-sdk-version") == 0 && i + 1 < argc) min_sdk = argv[++i];
        else if (strcmp(argv[i], "--target-sdk-version") == 0 && i + 1 < argc) target_sdk = argv[++i];
        else if (strcmp(argv[i], "--version-code") == 0 && i + 1 < argc) ver_code = argv[++i];
        else if (strcmp(argv[i], "--version-name") == 0 && i + 1 < argc) ver_name = argv[++i];
        else if ((strcmp(argv[i], "-I") == 0 || strcmp(argv[i], "-R") == 0 || strcmp(argv[i], "--extra-packages") == 0 ||
                  strcmp(argv[i], "--no-compress") == 0) && i + 1 < argc) i++;
        else if (strcmp(argv[i], "--auto-add-overlay") == 0 || strcmp(argv[i], "-v") == 0 ||
                 strcmp(argv[i], "--no-version-vectors") == 0) {}
        else if (argv[i][0] == '-') { fprintf(stderr, "aapt2 E: unknown option '%s'\n", argv[i]); return 1; }
        else if (ninputs < 1024) inputs[ninputs++] = argv[i];
    }

    if (!manifest_path) { fprintf(stderr, "aapt2 E: --manifest is required\n"); return 1; }
    char *msrc = read_file(manifest_path, NULL);
    if (!msrc) { fprintf(stderr, "aapt2 E: cannot read manifest %s\n", manifest_path); return 1; }
    XmlNode *mroot = xml_parse(msrc); free(msrc);
    if (!mroot) { fprintf(stderr, "aapt2 E: invalid manifest XML\n"); return 1; }
    const char *pkg_name = pkg_override ? pkg_override : xml_get_attr(mroot, "package");
    if (!pkg_name) pkg_name = "com.example.app";

    int icap = 32, nitems = 0;
    ResItem *items = a2_malloc((size_t)icap * sizeof(ResItem));
    for (int i = 0; i < ninputs; i++) {
        int flen = 0; char *fb = read_file(inputs[i], &flen);
        if (!fb) continue;
        if (flen >= 4 && memcmp(fb, "AAPT", 4) == 0) {
            parse_flat_bytes((const uint8_t *)fb, flen, &items, &nitems, &icap);
        } else if (flen >= 4 && fb[0] == 0x50 && fb[1] == 0x4B) {
            const uint8_t *u = (const uint8_t *)fb;
            int eocd = -1;
            for (int k = flen - 22; k >= 0 && k >= flen - 65557; k--)
                if (u[k] == 0x50 && u[k+1] == 0x4B && u[k+2] == 0x05 && u[k+3] == 0x06) { eocd = k; break; }
            if (eocd >= 0) {
                uint16_t nent = le16(u + eocd + 10);
                int pos = (int)le32(u + eocd + 16);
                for (uint16_t e = 0; e < nent && pos + 46 <= flen; e++) {
                    uint16_t fnl = le16(u + pos + 28), exl = le16(u + pos + 30), cml = le16(u + pos + 32);
                    char *fn = a2_strndup((const char *)(u + pos + 46), fnl);
                    pos += 46 + fnl + exl + cml;
                    uint8_t *eb = NULL; int elen = 0;
                    if (extract_zip_entry(u, flen, fn, &eb, &elen)) {
                        parse_flat_bytes(eb, elen, &items, &nitems, &icap);
                        free(eb);
                    }
                    free(fn);
                }
            }
        }
        free(fb);
    }

    /* Pass 1: Collect @+id/... from XML file resources before assigning IDs */
    int n_orig = nitems;
    for (int i = 0; i < n_orig; i++) {
        if (items[i].is_file && strstr(items[i].value, ".xml")) {
            char *tmp = a2_strndup((const char *)items[i].raw_bytes, (size_t)items[i].raw_len);
            XmlNode *xn = xml_parse(tmp);
            collect_ids_from_xml(xn, &items, &nitems, &icap);
            xml_free(xn); free(tmp);
        }
    }

    /* Pass 2: Assign real 0x7fXXYYYY IDs */
    char **types = NULL; int ntypes = 0;
    assign_resource_ids(items, nitems, &types, &ntypes);

    /* Pass 3: Encode AndroidManifest.xml and XML layouts with resolved 0x7fXXYYYY & 0x0101xxxx IDs */
    ABuf manifest_axml;
    encode_axml(mroot, items, nitems, pkg_override, min_sdk, target_sdk, ver_code, ver_name, &manifest_axml);

    for (int i = 0; i < nitems; i++) {
        if (items[i].is_file && strstr(items[i].value, ".xml")) {
            char *tmp = a2_strndup((const char *)items[i].raw_bytes, (size_t)items[i].raw_len);
            XmlNode *xn = xml_parse(tmp);
            ABuf ax;
            if (xn && encode_axml(xn, items, nitems, NULL, NULL, NULL, NULL, NULL, &ax)) {
                free(items[i].raw_bytes);
                items[i].raw_bytes = ax.data;
                items[i].raw_len = ax.len;
            }
            xml_free(xn); free(tmp);
        }
    }

    ABuf arsc;
    build_arsc(pkg_name, items, nitems, types, ntypes, &arsc);

    if (java_dir) {
        char rdir[1024]; snprintf(rdir, sizeof(rdir), "%s/%s", java_dir, pkg_name);
        for (char *p = rdir + strlen(java_dir) + 1; *p; p++) if (*p == '.') *p = '/';
        mkdir_p(rdir);
        char rpath[1024]; snprintf(rpath, sizeof(rpath), "%s/R.java", rdir);
        FILE *rf = fopen(rpath, "w");
        if (rf) {
            fprintf(rf, "package %s;\n\npublic final class R {\n", pkg_name);
            for (int t = 0; t < ntypes; t++) {
                char stype[256];
                sanitize_java_ident(types[t], stype, sizeof(stype));
                fprintf(rf, "    public static final class %s {\n", stype);
                StrSet seen_r = {0};
                for (int i = 0; i < nitems; i++) {
                    if (strcmp(items[i].type, types[t]) == 0) {
                        char sname[512];
                        sanitize_java_ident(items[i].name, sname, sizeof(sname));
                        int prev = seen_r.n;
                        strset_add(&seen_r, sname);
                        if (seen_r.n > prev)
                            fprintf(rf, "        public static final int %s = 0x%08x;\n", sname, items[i].res_id);
                    }
                }
                strset_free(&seen_r);
                fprintf(rf, "    }\n");
            }
            fprintf(rf, "}\n");
            fclose(rf);
        }
    }

    if (r_txt_path) {
        FILE *tf = fopen(r_txt_path, "w");
        if (tf) {
            for (int i = 0; i < nitems; i++) {
                fprintf(tf, "int %s %s 0x%08x\n", items[i].type, items[i].name, items[i].res_id);
            }
            fclose(tf);
        }
    }

    if (proguard_path) {
        FILE *pf = fopen(proguard_path, "w");
        if (pf) {
            fprintf(pf, "-keep class %s.R$* { <fields>; }\n", pkg_name);
            fclose(pf);
        }
    }

    int zcap = 16 + nitems, nz = 0;
    ZipEntry *zents = a2_malloc((size_t)zcap * sizeof(ZipEntry));
    zents[nz].name = a2_strdup("AndroidManifest.xml"); zents[nz].data = manifest_axml; nz++;
    zents[nz].name = a2_strdup("resources.arsc"); zents[nz].data = arsc; nz++;
    for (int i = 0; i < nitems; i++) {
        if (items[i].is_file) {
            if (nz >= zcap) { zcap *= 2; zents = a2_realloc(zents, (size_t)zcap * sizeof(ZipEntry)); }
            zents[nz].name = a2_strdup(items[i].value);
            abuf_init(&zents[nz].data);
            abuf_bytes(&zents[nz].data, items[i].raw_bytes, items[i].raw_len);
            nz++;
        }
    }
    if (assets_dir) add_assets_dir(assets_dir, "assets", &zents, &nz, &zcap);

    write_zip_file(out_apk, zents, nz);
    xml_free(mroot);
    return 0;
}

int cmd_dump(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "aapt2 E: usage: aapt2 dump <badging|packagename|permissions|resources|xmltree> <apk> [file]\n"); return 1; }
    const char *what = argv[0], *apk = argv[1];
    int alen = 0; char *ab = read_file(apk, &alen);
    if (!ab) { fprintf(stderr, "aapt2 E: cannot open %s\n", apk); return 1; }

    if (strcmp(what, "xmltree") == 0) {
        if (argc < 3) { fprintf(stderr, "aapt2 E: xmltree requires xml path\n"); return 1; }
        uint8_t *xb = NULL; int xlen = 0;
        if (extract_zip_entry((const uint8_t *)ab, alen, argv[2], &xb, &xlen)) {
            dump_axml_tree(xb, xlen); free(xb);
        }
    } else if (strcmp(what, "badging") == 0 || strcmp(what, "packagename") == 0 || strcmp(what, "permissions") == 0) {
        uint8_t *mb = NULL; int mlen = 0;
        int mode = (strcmp(what, "packagename") == 0) ? 1 : (strcmp(what, "permissions") == 0 ? 2 : 0);
        if (extract_zip_entry((const uint8_t *)ab, alen, "AndroidManifest.xml", &mb, &mlen)) {
            dump_axml_badging(mb, mlen, mode); free(mb);
        }
    } else if (strcmp(what, "resources") == 0) {
        uint8_t *rb = NULL; int rlen = 0;
        if (extract_zip_entry((const uint8_t *)ab, alen, "resources.arsc", &rb, &rlen)) {
            printf("Resource Table: %d bytes (magic=0x%04x, packages=%u)\n", rlen, le16(rb), le32(rb + 8));
            free(rb);
        }
    }
    free(ab);
    return 0;
}
