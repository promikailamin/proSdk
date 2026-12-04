#include "d8.h"
#include <zlib.h>
#include <sys/stat.h>
#include <dirent.h>

static uint16_t be16(const uint8_t *b, int *pos) {
    uint16_t v = (uint16_t)((b[*pos] << 8) | b[*pos + 1]);
    *pos += 2; return v;
}
static uint32_t be32(const uint8_t *b, int *pos) {
    uint32_t v = ((uint32_t)b[*pos] << 24) | ((uint32_t)b[*pos + 1] << 16) |
                 ((uint32_t)b[*pos + 2] << 8) | b[*pos + 3];
    *pos += 4; return v;
}
static uint16_t le16(const uint8_t *b) { return (uint16_t)(b[0] | (b[1] << 8)); }
static uint32_t le32(const uint8_t *b) {
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

static const char *cp_str(JvmClass *c, uint16_t idx) {
    if (idx == 0 || idx >= c->cp_count) return "";
    if (c->cp[idx].tag == 1 && c->cp[idx].utf8) return c->cp[idx].utf8;
    if ((c->cp[idx].tag == 7 || c->cp[idx].tag == 8) && c->cp[idx].idx1 < c->cp_count)
        return cp_str(c, c->cp[idx].idx1);
    return "";
}

static JvmClass *parse_class_bytes(const uint8_t *b, int sz, const char *label) {
    int pos = 0;
    if (sz < 24 || be32(b, &pos) != 0xCAFEBABE) {
        fprintf(stderr, "Error: Invalid class file: %s\n", label);
        return NULL;
    }
    be16(b, &pos);
    be16(b, &pos);

    JvmClass *c = d8_calloc(1, sizeof(JvmClass));
    c->cp_count = be16(b, &pos);
    c->cp = d8_calloc((size_t)c->cp_count, sizeof(JvmCpEntry));

    for (int i = 1; i < c->cp_count && pos < sz; i++) {
        uint8_t tag = b[pos++];
        c->cp[i].tag = tag;
        switch (tag) {
            case 1: {
                uint16_t len = be16(b, &pos);
                c->cp[i].utf8 = d8_strndup((const char *)(b + pos), len);
                pos += len;
                break;
            }
            case 3:
                c->cp[i].ival = (int32_t)be32(b, &pos);
                break;
            case 4: {
                uint32_t bits = be32(b, &pos);
                memcpy(&c->cp[i].fval, &bits, 4);
                break;
            }
            case 5: {
                uint64_t hi = be32(b, &pos), lo = be32(b, &pos);
                c->cp[i].lval = (int64_t)((hi << 32) | lo);
                i++;
                break;
            }
            case 6: {
                uint64_t hi = be32(b, &pos), lo = be32(b, &pos);
                uint64_t bits = (hi << 32) | lo;
                memcpy(&c->cp[i].dval, &bits, 8);
                i++;
                break;
            }
            case 7: case 8: case 16: case 19: case 20:
                c->cp[i].idx1 = be16(b, &pos);
                break;
            case 9: case 10: case 11: case 12: case 17: case 18:
                c->cp[i].idx1 = be16(b, &pos);
                c->cp[i].idx2 = be16(b, &pos);
                break;
            case 15:
                pos += 3;
                break;
        }
    }

    c->access_flags = be16(b, &pos);
    uint16_t this_idx = be16(b, &pos);
    uint16_t super_idx = be16(b, &pos);
    c->this_class = d8_strdup(cp_str(c, this_idx));
    c->super_class = super_idx ? d8_strdup(cp_str(c, super_idx)) : NULL;

    c->ninterfaces = be16(b, &pos);
    c->interfaces = d8_calloc((size_t)(c->ninterfaces ? c->ninterfaces : 1), sizeof(char *));
    for (int i = 0; i < c->ninterfaces; i++) {
        c->interfaces[i] = d8_strdup(cp_str(c, be16(b, &pos)));
    }

    c->nfields = be16(b, &pos);
    c->fields = d8_calloc((size_t)(c->nfields ? c->nfields : 1), sizeof(JvmField));
    for (int i = 0; i < c->nfields; i++) {
        c->fields[i].access_flags = be16(b, &pos);
        c->fields[i].name = d8_strdup(cp_str(c, be16(b, &pos)));
        c->fields[i].desc = d8_strdup(cp_str(c, be16(b, &pos)));
        uint16_t ac = be16(b, &pos);
        for (int a = 0; a < ac; a++) {
            const char *aname = cp_str(c, be16(b, &pos));
            uint32_t al = be32(b, &pos);
            if (strcmp(aname, "ConstantValue") == 0 && al == 2 && pos + 2 <= sz) {
                c->fields[i].const_val_idx = be16(b, &pos);
            } else {
                pos += (int)al;
            }
        }
    }

    c->nmethods = be16(b, &pos);
    c->methods = d8_calloc((size_t)(c->nmethods ? c->nmethods : 1), sizeof(JvmMethod));
    for (int i = 0; i < c->nmethods; i++) {
        c->methods[i].access_flags = be16(b, &pos);
        c->methods[i].name = d8_strdup(cp_str(c, be16(b, &pos)));
        c->methods[i].desc = d8_strdup(cp_str(c, be16(b, &pos)));
        uint16_t ac = be16(b, &pos);
        for (int a = 0; a < ac; a++) {
            const char *aname = cp_str(c, be16(b, &pos));
            uint32_t al = be32(b, &pos);
            int attr_end = pos + (int)al;
            if (strcmp(aname, "Code") == 0 && pos + 8 <= attr_end) {
                c->methods[i].max_stack = be16(b, &pos);
                c->methods[i].max_locals = be16(b, &pos);
                uint32_t clen = be32(b, &pos);
                if (pos + (int)clen <= attr_end) {
                    c->methods[i].code_len = clen;
                    c->methods[i].code = d8_malloc(clen ? clen : 1);
                    memcpy(c->methods[i].code, b + pos, clen);
                    pos += (int)clen;
                    if (pos + 2 <= attr_end) {
                        uint16_t ex_cnt = be16(b, &pos);
                        c->methods[i].nexcs = ex_cnt;
                        if (ex_cnt > 0 && pos + ex_cnt * 8 <= attr_end) {
                            c->methods[i].excs = d8_calloc(ex_cnt, sizeof(JvmExc));
                            for (int e = 0; e < ex_cnt; e++) {
                                c->methods[i].excs[e].start_pc = be16(b, &pos);
                                c->methods[i].excs[e].end_pc = be16(b, &pos);
                                c->methods[i].excs[e].handler_pc = be16(b, &pos);
                                uint16_t ct = be16(b, &pos);
                                c->methods[i].excs[e].catch_type = ct ? d8_strdup(cp_str(c, ct)) : NULL;
                            }
                        }
                    }
                }
            }
            pos = attr_end;
        }
    }

    uint16_t cac = be16(b, &pos);
    for (int a = 0; a < cac && pos + 6 <= sz; a++) {
        const char *aname = cp_str(c, be16(b, &pos));
        uint32_t al = be32(b, &pos);
        if (strcmp(aname, "SourceFile") == 0 && al == 2 && pos + 2 <= sz) {
            c->source_file = d8_strdup(cp_str(c, be16(b, &pos)));
        } else {
            pos += (int)al;
        }
    }

    return c;
}

static void add_class(JvmClass ***arr, int *n, int *cap, JvmClass *c) {
    /* module-info / package-info-less module descriptors are not Dalvik classes: a class named
     * "module-info" makes ART reject the whole dex file (every class in it then "isn't found"). */
    if ((c->access_flags & 0x8000) || !c->this_class || !c->this_class[0] ||
        strcmp(c->this_class, "module-info") == 0 ||
        (strlen(c->this_class) >= 12 && strcmp(c->this_class + strlen(c->this_class) - 12, "/module-info") == 0)) {
        return;
    }
    if (*n >= *cap) { *cap *= 2; *arr = d8_realloc(*arr, (size_t)(*cap) * sizeof(JvmClass *)); }
    (*arr)[(*n)++] = c;
}

static bool load_zip_archive(const uint8_t *buf, int sz, const char *path,
                             JvmClass ***out_classes, int *out_n, int *out_cap) {
    int eocd = -1;
    for (int i = sz - 22; i >= 0 && i >= sz - 65557; i--) {
        if (buf[i] == 0x50 && buf[i+1] == 0x4B && buf[i+2] == 0x05 && buf[i+3] == 0x06) {
            eocd = i; break;
        }
    }
    if (eocd < 0) { fprintf(stderr, "Error: Invalid zip/jar archive: %s\n", path); return false; }
    uint16_t nentries = le16(buf + eocd + 10);
    uint32_t cd_off = le32(buf + eocd + 16);
    int pos = (int)cd_off;

    for (uint16_t i = 0; i < nentries && pos + 46 <= sz; i++) {
        if (le32(buf + pos) != 0x02014B50) break;
        uint16_t method = le16(buf + pos + 10);
        uint32_t comp_sz = le32(buf + pos + 20);
        uint32_t uncomp_sz = le32(buf + pos + 24);
        uint16_t fname_len = le16(buf + pos + 28);
        uint16_t extra_len = le16(buf + pos + 30);
        uint16_t cmt_len = le16(buf + pos + 32);
        uint32_t lfh_off = le32(buf + pos + 42);
        char *fname = d8_strndup((const char *)(buf + pos + 46), fname_len);
        pos += 46 + fname_len + extra_len + cmt_len;

        /* skip META-INF/** (multi-release copies under META-INF/versions/N, module descriptors) */
        if (fname_len > 6 && strcmp(fname + fname_len - 6, ".class") == 0 &&
            strncmp(fname, "META-INF/", 9) != 0 && strstr(fname, "module-info") == NULL &&
            (int)lfh_off + 30 <= sz && le32(buf + lfh_off) == 0x04034B50) {
            uint16_t lf_fn = le16(buf + lfh_off + 26);
            uint16_t lf_ex = le16(buf + lfh_off + 28);
            int data_off = (int)lfh_off + 30 + lf_fn + lf_ex;
            if (data_off + (int)comp_sz <= sz) {
                uint8_t *raw = NULL;
                bool ok = false;
                if (method == 0) {
                    raw = d8_malloc(uncomp_sz ? uncomp_sz : 1);
                    memcpy(raw, buf + data_off, uncomp_sz);
                    ok = true;
                } else if (method == 8) {
                    raw = d8_malloc(uncomp_sz ? uncomp_sz : 1);
                    z_stream zs; memset(&zs, 0, sizeof(zs));
                    zs.next_in = (Bytef *)(buf + data_off);
                    zs.avail_in = comp_sz;
                    zs.next_out = raw;
                    zs.avail_out = uncomp_sz;
                    if (inflateInit2(&zs, -MAX_WBITS) == Z_OK) {
                        int rc = inflate(&zs, Z_FINISH);
                        ok = (rc == Z_STREAM_END || rc == Z_OK);
                        inflateEnd(&zs);
                    }
                }
                if (ok) {
                    JvmClass *jc = parse_class_bytes(raw, (int)uncomp_sz, fname);
                    if (jc) add_class(out_classes, out_n, out_cap, jc);
                }
                free(raw);
            }
        }
        free(fname);
    }
    return true;
}

bool load_input_file(const char *path, JvmClass ***out_classes, int *out_nclasses, int *out_cap) {
    struct stat st;
    if (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (!d) return false;
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            char sub[1024]; snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
            struct stat sst;
            if (stat(sub, &sst) == 0 && S_ISDIR(sst.st_mode)) {
                load_input_file(sub, out_classes, out_nclasses, out_cap);
            } else {
                size_t l = strlen(de->d_name);
                if (l > 6 && strcmp(de->d_name + l - 6, ".class") == 0) {
                    load_input_file(sub, out_classes, out_nclasses, out_cap);
                }
            }
        }
        closedir(d);
        return true;
    }

    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "Error: File not found: %s\n", path); return false; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = d8_malloc((size_t)(sz > 0 ? sz : 1));
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);

    if (rd >= 4 && buf[0] == 0xCA && buf[1] == 0xFE && buf[2] == 0xBA && buf[3] == 0xBE) {
        JvmClass *jc = parse_class_bytes(buf, (int)rd, path);
        free(buf);
        if (!jc) return false;
        add_class(out_classes, out_nclasses, out_cap, jc);
        return true;
    }
    if (rd >= 4 && buf[0] == 0x50 && buf[1] == 0x4B) {
        bool ok = load_zip_archive(buf, (int)rd, path, out_classes, out_nclasses, out_cap);
        free(buf);
        return ok;
    }
    free(buf);
    fprintf(stderr, "Error: Unsupported input file format: %s\n", path);
    return false;
}
