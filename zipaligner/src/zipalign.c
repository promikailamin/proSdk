#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint16_t le16(const uint8_t *b) { return (uint16_t)(b[0] | (b[1] << 8)); }
static uint32_t le32(const uint8_t *b) {
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}
static void w16(uint8_t *b, uint16_t v) { b[0] = (uint8_t)(v & 0xFF); b[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *b, uint32_t v) {
    b[0] = (uint8_t)(v & 0xFF); b[1] = (uint8_t)((v >> 8) & 0xFF);
    b[2] = (uint8_t)((v >> 16) & 0xFF); b[3] = (uint8_t)(v >> 24);
}

typedef struct { uint8_t *data; int len; int cap; } ZBuf;
static void zb_init(ZBuf *z) { z->cap = 1024; z->len = 0; z->data = malloc((size_t)z->cap); }
static void zb_bytes(ZBuf *z, const void *p, int n) {
    if (n <= 0) return;
    if (z->len + n > z->cap) { while (z->len + n > z->cap) z->cap *= 2; z->data = realloc(z->data, (size_t)z->cap); }
    memcpy(z->data + z->len, p, (size_t)n);
    z->len += n;
}

static uint8_t *read_all(const char *path, int *out_sz) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *b = malloc((size_t)(sz > 0 ? sz : 1));
    *out_sz = (int)fread(b, 1, (size_t)sz, f);
    fclose(f);
    return b;
}

static int find_eocd(const uint8_t *b, int sz) {
    for (int i = sz - 22; i >= 0 && i >= sz - 65557; i--) {
        if (b[i] == 0x50 && b[i+1] == 0x4B && b[i+2] == 0x05 && b[i+3] == 0x06) return i;
    }
    return -1;
}

static bool ends_with(const char *s, const char *suf) {
    size_t ls = strlen(s), lsf = strlen(suf);
    return ls >= lsf && strcmp(s + ls - lsf, suf) == 0;
}

static void print_usage(void) {
    printf(
        "Zip alignment utility\n"
        "Usage: zipalign [-f] [-p] [-v] [-z] <align> infile.apk outfile.apk\n"
        "       zipalign -c [-p] [-v] <align> infile.apk\n"
    );
}

int main(int argc, char **argv) {
    bool check_only = false, force = false, page_align = false, verbose = false;
    int i = 1;
    while (i < argc && argv[i][0] == '-') {
        const char *f = argv[i++];
        if (strcmp(f, "-h") == 0 || strcmp(f, "--help") == 0) { print_usage(); return 0; }
        for (int k = 1; f[k]; k++) {
            if (f[k] == 'c') check_only = true;
            else if (f[k] == 'f') force = true;
            else if (f[k] == 'p') page_align = true;
            else if (f[k] == 'v') verbose = true;
            else if (f[k] == 'z') {}
        }
    }

    if (check_only) {
        if (i + 1 >= argc) { print_usage(); return 2; }
        int align = atoi(argv[i++]);
        const char *in_path = argv[i++];
        int sz = 0; uint8_t *buf = read_all(in_path, &sz);
        if (!buf) { fprintf(stderr, "Unable to open '%s'\n", in_path); return 1; }
        int eocd = find_eocd(buf, sz);
        if (eocd < 0) { fprintf(stderr, "Invalid zip '%s'\n", in_path); return 1; }
        uint16_t nent = le16(buf + eocd + 10);
        int pos = (int)le32(buf + eocd + 16);
        bool ok = true;
        for (uint16_t e = 0; e < nent && pos + 46 <= sz; e++) {
            uint16_t method = le16(buf + pos + 10);
            uint16_t fnl = le16(buf + pos + 28), exl = le16(buf + pos + 30), cml = le16(buf + pos + 32);
            uint32_t lfh = le32(buf + pos + 42);
            char *fn = malloc(fnl + 1); memcpy(fn, buf + pos + 46, fnl); fn[fnl] = '\0';
            pos += 46 + fnl + exl + cml;
            if (method == 0) {
                uint32_t doff = lfh + 30 + le16(buf + lfh + 26) + le16(buf + lfh + 28);
                int req = (page_align && ends_with(fn, ".so")) ? 16384 : align;
                if (req > 0 && (doff % (uint32_t)req) != 0) {
                    if (verbose) printf("%8u %s (BAD - %u)\n", doff, fn, doff % (uint32_t)req);
                    ok = false;
                } else if (verbose) {
                    printf("%8u %s (OK)\n", doff, fn);
                }
            }
            free(fn);
        }
        if (verbose) printf("Verification %s\n", ok ? "succesful" : "FAILED");
        free(buf);
        return ok ? 0 : 1;
    }

    if (i + 2 >= argc) { print_usage(); return 2; }
    int align = atoi(argv[i++]);
    const char *in_path = argv[i++];
    const char *out_path = argv[i++];
    (void)force;

    int sz = 0; uint8_t *buf = read_all(in_path, &sz);
    if (!buf) { fprintf(stderr, "Unable to open '%s'\n", in_path); return 1; }
    int eocd = find_eocd(buf, sz);
    if (eocd < 0) { fprintf(stderr, "Invalid zip '%s'\n", in_path); return 1; }

    uint16_t nent = le16(buf + eocd + 10);
    int cd_pos = (int)le32(buf + eocd + 16);

    ZBuf out, cd;
    zb_init(&out); zb_init(&cd);

    for (uint16_t e = 0; e < nent && cd_pos + 46 <= sz; e++) {
        uint16_t method = le16(buf + cd_pos + 10);
        uint32_t csz = le32(buf + cd_pos + 20);
        uint16_t fnl = le16(buf + cd_pos + 28), exl = le16(buf + cd_pos + 30), cml = le16(buf + cd_pos + 32);
        uint32_t old_lfh = le32(buf + cd_pos + 42);
        char *fn = malloc(fnl + 1); memcpy(fn, buf + cd_pos + 46, fnl); fn[fnl] = '\0';

        uint16_t lf_fnl = le16(buf + old_lfh + 26);
        uint16_t lf_exl = le16(buf + old_lfh + 28);
        uint32_t old_data = old_lfh + 30 + lf_fnl + lf_exl;

        uint32_t new_lfh = (uint32_t)out.len;
        int pad = 0;
        if (method == 0) {
            int req = (page_align && ends_with(fn, ".so")) ? 16384 : align;
            if (req > 1) {
                uint32_t base = new_lfh + 30 + lf_fnl + lf_exl;
                int rem = (int)(base % (uint32_t)req);
                if (rem != 0) pad = req - rem;
            }
        }

        uint8_t lfh_hdr[30];
        memcpy(lfh_hdr, buf + old_lfh, 30);
        w16(lfh_hdr + 28, (uint16_t)(lf_exl + pad));
        zb_bytes(&out, lfh_hdr, 30);
        zb_bytes(&out, buf + old_lfh + 30, lf_fnl + lf_exl);
        for (int p = 0; p < pad; p++) { uint8_t z = 0; zb_bytes(&out, &z, 1); }
        zb_bytes(&out, buf + old_data, (int)csz);

        uint8_t cd_hdr[46];
        memcpy(cd_hdr, buf + cd_pos, 46);
        w32(cd_hdr + 42, new_lfh);
        zb_bytes(&cd, cd_hdr, 46);
        zb_bytes(&cd, buf + cd_pos + 46, fnl + exl + cml);

        if (verbose) printf("%8u %s (OK - aligned %d)\n", new_lfh + 30 + lf_fnl + lf_exl + (uint32_t)pad, fn, pad);
        free(fn);
        cd_pos += 46 + fnl + exl + cml;
    }

    uint32_t new_cd_off = (uint32_t)out.len;
    zb_bytes(&out, cd.data, cd.len);
    uint8_t eocd_out[22];
    memcpy(eocd_out, buf + eocd, 22);
    w32(eocd_out + 16, new_cd_off);
    w32(eocd_out + 12, (uint32_t)cd.len);
    zb_bytes(&out, eocd_out, 22);

    FILE *fo = fopen(out_path, "wb");
    if (!fo) { fprintf(stderr, "Unable to write '%s'\n", out_path); return 1; }
    fwrite(out.data, 1, (size_t)out.len, fo);
    fclose(fo);
    free(buf); free(out.data); free(cd.data);
    return 0;
}
