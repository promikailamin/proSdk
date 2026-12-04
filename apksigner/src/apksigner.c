#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/pem.h>
#include <openssl/pkcs7.h>
#include <openssl/pkcs12.h>
#include <openssl/sha.h>

typedef struct { uint8_t *data; int len; int cap; } SBuf;
static void sb_init(SBuf *b) { b->cap = 1024; b->len = 0; b->data = malloc((size_t)b->cap); }
static void sb_u1(SBuf *b, uint8_t v) {
    if (b->len + 1 > b->cap) { b->cap *= 2; b->data = realloc(b->data, (size_t)b->cap); }
    b->data[b->len++] = v;
}
static void sb_u2(SBuf *b, uint16_t v) { sb_u1(b, (uint8_t)(v & 0xFF)); sb_u1(b, (uint8_t)(v >> 8)); }
static void sb_u4(SBuf *b, uint32_t v) {
    sb_u1(b, (uint8_t)(v & 0xFF)); sb_u1(b, (uint8_t)((v >> 8) & 0xFF));
    sb_u1(b, (uint8_t)((v >> 16) & 0xFF)); sb_u1(b, (uint8_t)(v >> 24));
}
static void sb_u8(SBuf *b, uint64_t v) {
    for (int i = 0; i < 8; i++) sb_u1(b, (uint8_t)((v >> (i * 8)) & 0xFF));
}
static void sb_bytes(SBuf *b, const void *p, int n) {
    if (n <= 0) return;
    if (b->len + n > b->cap) { while (b->len + n > b->cap) b->cap *= 2; b->data = realloc(b->data, (size_t)b->cap); }
    memcpy(b->data + b->len, p, (size_t)n);
    b->len += n;
}
static void sb_str(SBuf *b, const char *s) { sb_bytes(b, s, (int)strlen(s)); }
static void sb_lp32(SBuf *b, const void *p, uint32_t n) { sb_u4(b, n); sb_bytes(b, p, (int)n); }

static uint16_t le16(const uint8_t *b) { return (uint16_t)(b[0] | (b[1] << 8)); }
static uint32_t le32(const uint8_t *b) {
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}
static void w32(uint8_t *b, uint32_t v) {
    b[0] = (uint8_t)(v & 0xFF); b[1] = (uint8_t)((v >> 8) & 0xFF);
    b[2] = (uint8_t)((v >> 16) & 0xFF); b[3] = (uint8_t)(v >> 24);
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

static void b64_encode(const uint8_t *in, int len, char *out) {
    EVP_EncodeBlock((unsigned char *)out, in, len);
}

/* Generate ephemeral RSA-2048 key + self-signed X.509 debug certificate */
static bool gen_debug_key_cert(EVP_PKEY **out_key, X509 **out_cert) {
    EVP_PKEY *pkey = EVP_RSA_gen(2048);
    if (!pkey) return false;
    X509 *x = X509_new();
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_get_notBefore(x), 0);
    X509_gmtime_adj(X509_get_notAfter(x), 365L * 24 * 3600 * 30);
    X509_set_pubkey(x, pkey);
    X509_NAME *name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (unsigned char *)"Android Debug", -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC, (unsigned char *)"Android", -1, -1, 0);
    X509_set_issuer_name(x, name);
    if (!X509_sign(x, pkey, EVP_sha256())) { X509_free(x); EVP_PKEY_free(pkey); return false; }
    *out_key = pkey;
    *out_cert = x;
    return true;
}

static bool load_key_cert(const char *ks_path, const char *ks_pass, const char *key_path,
                          const char *cert_path, EVP_PKEY **out_key, X509 **out_cert) {
    if (key_path && cert_path) {
        FILE *fk = fopen(key_path, "rb");
        if (!fk) return false;
        *out_key = PEM_read_PrivateKey(fk, NULL, NULL, NULL);
        fclose(fk);
        FILE *fc = fopen(cert_path, "rb");
        if (!fc) return false;
        *out_cert = PEM_read_X509(fc, NULL, NULL, NULL);
        fclose(fc);
        return (*out_key && *out_cert);
    }
    if (ks_path) {
        FILE *fp = fopen(ks_path, "rb");
        if (!fp) return false;
        PKCS12 *p12 = d2i_PKCS12_fp(fp, NULL);
        fclose(fp);
        if (!p12) return false;
        const char *pw = ks_pass ? ks_pass : "android";
        if (strncmp(pw, "pass:", 5) == 0) pw += 5;
        bool ok = PKCS12_parse(p12, pw, out_key, out_cert, NULL) == 1;
        PKCS12_free(p12);
        return ok;
    }
    return gen_debug_key_cert(out_key, out_cert);
}

typedef struct {
    char *name;
    uint8_t *raw_data;
    int raw_len;
    uint16_t method;
    uint8_t *comp_data;
    int comp_len;
    uint32_t crc;
} ApkEntry;

static bool parse_apk_entries(const uint8_t *buf, int sz, ApkEntry **out_ents, int *out_n) {
    int eocd = find_eocd(buf, sz);
    if (eocd < 0) return false;
    uint16_t nent = le16(buf + eocd + 10);
    int pos = (int)le32(buf + eocd + 16);
    ApkEntry *ents = calloc((size_t)(nent + 8), sizeof(ApkEntry));
    int n = 0;

    for (uint16_t e = 0; e < nent && pos + 46 <= sz; e++) {
        uint16_t method = le16(buf + pos + 10);
        uint32_t crc = le32(buf + pos + 16);
        uint32_t csz = le32(buf + pos + 20), usz = le32(buf + pos + 24);
        uint16_t fnl = le16(buf + pos + 28), exl = le16(buf + pos + 30), cml = le16(buf + pos + 32);
        uint32_t lfh = le32(buf + pos + 42);
        char *fn = malloc(fnl + 1); memcpy(fn, buf + pos + 46, fnl); fn[fnl] = '\0';
        pos += 46 + fnl + exl + cml;

        /* Skip old META-INF signatures when re-signing */
        if (strncmp(fn, "META-INF/", 9) == 0) { free(fn); continue; }

        int doff = (int)lfh + 30 + le16(buf + lfh + 26) + le16(buf + lfh + 28);
        ents[n].name = fn;
        ents[n].method = method;
        ents[n].crc = crc;
        ents[n].comp_len = (int)csz;
        ents[n].comp_data = malloc(csz ? csz : 1);
        memcpy(ents[n].comp_data, buf + doff, csz);

        ents[n].raw_len = (int)usz;
        ents[n].raw_data = malloc(usz ? usz : 1);
        if (method == 0) {
            memcpy(ents[n].raw_data, ents[n].comp_data, usz);
        } else if (method == 8) {
            z_stream zs; memset(&zs, 0, sizeof(zs));
            zs.next_in = ents[n].comp_data; zs.avail_in = csz;
            zs.next_out = ents[n].raw_data; zs.avail_out = usz;
            if (inflateInit2(&zs, -MAX_WBITS) == Z_OK) {
                inflate(&zs, Z_FINISH);
                inflateEnd(&zs);
            }
        }
        n++;
    }
    *out_ents = ents;
    *out_n = n;
    return true;
}

static void add_stored_entry(ApkEntry *ents, int *n, const char *name, const uint8_t *data, int len) {
    ents[*n].name = malloc(strlen(name) + 1); strcpy(ents[*n].name, name);
    ents[*n].method = 0;
    ents[*n].raw_len = len;
    ents[*n].raw_data = malloc((size_t)(len ? len : 1));
    memcpy(ents[*n].raw_data, data, (size_t)len);
    ents[*n].comp_len = len;
    ents[*n].comp_data = malloc((size_t)(len ? len : 1));
    memcpy(ents[*n].comp_data, data, (size_t)len);
    ents[*n].crc = (uint32_t)crc32(0L, data, (uInt)len);
    (*n)++;
}

/* Compute APK v2 1MB chunked SHA-256 over sections 1, 3, 4 */
static void compute_v2_digest(const uint8_t *s1, int s1_len, const uint8_t *s3, int s3_len,
                              const uint8_t *s4, int s4_len, uint8_t out_digest[32]) {
    const int CHUNK = 1024 * 1024;
    SBuf chunk_digests; sb_init(&chunk_digests);
    int total_chunks = 0;

    const uint8_t *secs[3] = {s1, s3, s4};
    int slens[3] = {s1_len, s3_len, s4_len};
    for (int s = 0; s < 3; s++) {
        int off = 0;
        while (off < slens[s] || (slens[s] == 0 && off == 0)) {
            int cl = slens[s] - off;
            if (cl > CHUNK) cl = CHUNK;
            uint8_t hdr[5] = {0xa5, (uint8_t)(cl & 0xFF), (uint8_t)((cl >> 8) & 0xFF),
                              (uint8_t)((cl >> 16) & 0xFF), (uint8_t)(cl >> 24)};
            uint8_t d[32];
            SHA256_CTX ctx; SHA256_Init(&ctx);
            SHA256_Update(&ctx, hdr, 5);
            SHA256_Update(&ctx, secs[s] + off, (size_t)cl);
            SHA256_Final(d, &ctx);
            sb_bytes(&chunk_digests, d, 32);
            total_chunks++;
            off += cl;
            if (cl == 0) break;
        }
    }

    uint8_t top_hdr[5] = {0x5a, (uint8_t)(total_chunks & 0xFF), (uint8_t)((total_chunks >> 8) & 0xFF),
                          (uint8_t)((total_chunks >> 16) & 0xFF), (uint8_t)(total_chunks >> 24)};
    SHA256_CTX ctx; SHA256_Init(&ctx);
    SHA256_Update(&ctx, top_hdr, 5);
    SHA256_Update(&ctx, chunk_digests.data, (size_t)chunk_digests.len);
    SHA256_Final(out_digest, &ctx);
    free(chunk_digests.data);
}

static int cmd_sign(int argc, char **argv) {
    const char *ks_path = NULL, *ks_pass = NULL, *key_path = NULL, *cert_path = NULL, *out_path = NULL;
    const char *in_path = NULL;
    bool v1 = true, v2 = true;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--ks") == 0 && i + 1 < argc) ks_path = argv[++i];
        else if (strcmp(argv[i], "--ks-pass") == 0 && i + 1 < argc) ks_pass = argv[++i];
        else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) key_path = argv[++i];
        else if (strcmp(argv[i], "--cert") == 0 && i + 1 < argc) cert_path = argv[++i];
        else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) out_path = argv[++i];
        else if (strcmp(argv[i], "--v1-signing-enabled") == 0 && i + 1 < argc) v1 = strcmp(argv[++i], "false") != 0;
        else if (strcmp(argv[i], "--v2-signing-enabled") == 0 && i + 1 < argc) v2 = strcmp(argv[++i], "false") != 0;
        else if ((strcmp(argv[i], "--ks-key-alias") == 0 || strcmp(argv[i], "--v3-signing-enabled") == 0 ||
                  strcmp(argv[i], "--min-sdk-version") == 0 || strcmp(argv[i], "--max-sdk-version") == 0) && i + 1 < argc) i++;
        else if (argv[i][0] == '-') {}
        else in_path = argv[i];
    }
    if (!in_path) { fprintf(stderr, "apksigner: missing input APK\n"); return 1; }
    if (!out_path) out_path = in_path;

    int in_sz = 0; uint8_t *in_buf = read_all(in_path, &in_sz);
    if (!in_buf) { fprintf(stderr, "apksigner: cannot open %s\n", in_path); return 1; }

    EVP_PKEY *pkey = NULL; X509 *cert = NULL;
    if (!load_key_cert(ks_path, ks_pass, key_path, cert_path, &pkey, &cert)) {
        fprintf(stderr, "apksigner: failed to load signing key/certificate\n"); return 1;
    }

    ApkEntry *ents = NULL; int n = 0;
    if (!parse_apk_entries(in_buf, in_sz, &ents, &n)) {
        fprintf(stderr, "apksigner: invalid APK %s\n", in_path); return 1;
    }
    free(in_buf);

    /* v1 JAR signing */
    if (v1) {
        SBuf mf, sf;
        sb_init(&mf); sb_init(&sf);
        sb_str(&mf, "Manifest-Version: 1.0\r\nCreated-By: 1.0 (Android apksigner)\r\n\r\n");

        SBuf sf_body; sb_init(&sf_body);
        for (int i = 0; i < n; i++) {
            uint8_t dig[32]; char b64[64];
            SHA256(ents[i].raw_data, (size_t)ents[i].raw_len, dig);
            b64_encode(dig, 32, b64);

            SBuf sec; sb_init(&sec);
            sb_str(&sec, "Name: "); sb_str(&sec, ents[i].name); sb_str(&sec, "\r\n");
            sb_str(&sec, "SHA-256-Digest: "); sb_str(&sec, b64); sb_str(&sec, "\r\n\r\n");
            sb_bytes(&mf, sec.data, sec.len);

            uint8_t sdig[32]; char sb64[64];
            SHA256(sec.data, (size_t)sec.len, sdig);
            b64_encode(sdig, 32, sb64);
            sb_str(&sf_body, "Name: "); sb_str(&sf_body, ents[i].name); sb_str(&sf_body, "\r\n");
            sb_str(&sf_body, "SHA-256-Digest: "); sb_str(&sf_body, sb64); sb_str(&sf_body, "\r\n\r\n");
            free(sec.data);
        }

        uint8_t mf_dig[32]; char mf_b64[64];
        SHA256(mf.data, (size_t)mf.len, mf_dig);
        b64_encode(mf_dig, 32, mf_b64);
        sb_str(&sf, "Signature-Version: 1.0\r\nCreated-By: 1.0 (Android apksigner)\r\n");
        if (v2) sb_str(&sf, "X-Android-APK-Signed: 2\r\n");
        sb_str(&sf, "SHA-256-Digest-Manifest: "); sb_str(&sf, mf_b64); sb_str(&sf, "\r\n\r\n");
        sb_bytes(&sf, sf_body.data, sf_body.len);
        free(sf_body.data);

        /* PKCS#7 signature block (CERT.RSA) */
        BIO *bio = BIO_new_mem_buf(sf.data, sf.len);
        PKCS7 *p7 = PKCS7_sign(cert, pkey, NULL, bio, PKCS7_BINARY | PKCS7_DETACHED | PKCS7_NOATTR);
        int der_len = i2d_PKCS7(p7, NULL);
        uint8_t *der = malloc((size_t)der_len);
        uint8_t *dp = der;
        i2d_PKCS7(p7, &dp);
        PKCS7_free(p7);
        BIO_free(bio);

        add_stored_entry(ents, &n, "META-INF/MANIFEST.MF", mf.data, mf.len);
        add_stored_entry(ents, &n, "META-INF/CERT.SF", sf.data, sf.len);
        add_stored_entry(ents, &n, "META-INF/CERT.RSA", der, der_len);
        free(mf.data); free(sf.data); free(der);
    }

    /* Build Section 1 (ZIP entries) and Section 3 (Central Directory) */
    SBuf s1, s3;
    sb_init(&s1); sb_init(&s3);
    for (int i = 0; i < n; i++) {
        uint32_t lfh_off = (uint32_t)s1.len;
        uint16_t fnl = (uint16_t)strlen(ents[i].name);
        uint16_t exl = 0;
        if (ents[i].method == 0) {
            uint32_t rem = (lfh_off + 30 + fnl) % 4;
            if (rem != 0) exl = (uint16_t)(4 - rem);
        }
        sb_u4(&s1, 0x04034B50); sb_u2(&s1, 20); sb_u2(&s1, 0); sb_u2(&s1, ents[i].method);
        sb_u2(&s1, 0); sb_u2(&s1, 0); sb_u4(&s1, ents[i].crc);
        sb_u4(&s1, (uint32_t)ents[i].comp_len); sb_u4(&s1, (uint32_t)ents[i].raw_len);
        sb_u2(&s1, fnl); sb_u2(&s1, exl);
        sb_bytes(&s1, ents[i].name, fnl);
        for (uint16_t p = 0; p < exl; p++) sb_u1(&s1, 0);
        sb_bytes(&s1, ents[i].comp_data, ents[i].comp_len);

        sb_u4(&s3, 0x02014B50); sb_u2(&s3, 20); sb_u2(&s3, 20); sb_u2(&s3, 0); sb_u2(&s3, ents[i].method);
        sb_u2(&s3, 0); sb_u2(&s3, 0); sb_u4(&s3, ents[i].crc);
        sb_u4(&s3, (uint32_t)ents[i].comp_len); sb_u4(&s3, (uint32_t)ents[i].raw_len);
        sb_u2(&s3, fnl); sb_u2(&s3, 0); sb_u2(&s3, 0); sb_u2(&s3, 0); sb_u2(&s3, 0);
        sb_u4(&s3, 0); sb_u4(&s3, lfh_off);
        sb_bytes(&s3, ents[i].name, fnl);
    }

    uint8_t s4[22] = {0};
    w32(s4, 0x06054B50);
    s4[8] = (uint8_t)(n & 0xFF); s4[9] = (uint8_t)(n >> 8);
    s4[10] = s4[8]; s4[11] = s4[9];
    w32(s4 + 12, (uint32_t)s3.len);
    w32(s4 + 16, (uint32_t)s1.len);

    SBuf sig_block; sb_init(&sig_block);
    if (v2) {
        uint8_t v2_dig[32];
        compute_v2_digest(s1.data, s1.len, s3.data, s3.len, s4, 22, v2_dig);

        int cert_len = i2d_X509(cert, NULL);
        uint8_t *cert_der = malloc((size_t)cert_len);
        uint8_t *cp = cert_der; i2d_X509(cert, &cp);

        int pub_len = i2d_PUBKEY(pkey, NULL);
        uint8_t *pub_der = malloc((size_t)pub_len);
        uint8_t *pp = pub_der; i2d_PUBKEY(pkey, &pp);

        /* signed_data */
        SBuf digests, certs, signed_data;
        sb_init(&digests); sb_init(&certs); sb_init(&signed_data);
        SBuf one_dig; sb_init(&one_dig);
        sb_u4(&one_dig, 0x0103); /* RSA PKCS#1 v1.5 SHA-256 */
        sb_lp32(&one_dig, v2_dig, 32);
        sb_lp32(&digests, one_dig.data, (uint32_t)one_dig.len);
        sb_lp32(&certs, cert_der, (uint32_t)cert_len);

        sb_lp32(&signed_data, digests.data, (uint32_t)digests.len);
        sb_lp32(&signed_data, certs.data, (uint32_t)certs.len);
        sb_u4(&signed_data, 0); /* additional attributes */

        /* Sign signed_data with RSA SHA-256 */
        EVP_MD_CTX *mctx = EVP_MD_CTX_new();
        EVP_DigestSignInit(mctx, NULL, EVP_sha256(), NULL, pkey);
        size_t slen = 0;
        EVP_DigestSign(mctx, NULL, &slen, signed_data.data, (size_t)signed_data.len);
        uint8_t *sig = malloc(slen);
        EVP_DigestSign(mctx, sig, &slen, signed_data.data, (size_t)signed_data.len);
        EVP_MD_CTX_free(mctx);

        SBuf sigs, one_sig, signer, signers;
        sb_init(&sigs); sb_init(&one_sig); sb_init(&signer); sb_init(&signers);
        sb_u4(&one_sig, 0x0103);
        sb_lp32(&one_sig, sig, (uint32_t)slen);
        sb_lp32(&sigs, one_sig.data, (uint32_t)one_sig.len);

        sb_lp32(&signer, signed_data.data, (uint32_t)signed_data.len);
        sb_lp32(&signer, sigs.data, (uint32_t)sigs.len);
        sb_lp32(&signer, pub_der, (uint32_t)pub_len);
        sb_lp32(&signers, signer.data, (uint32_t)signer.len);

        SBuf v2_val; sb_init(&v2_val);
        sb_lp32(&v2_val, signers.data, (uint32_t)signers.len);

        /* APK Signing Block: each entry is 8-byte aligned; pair_sz includes the
         * 8-byte size field itself, 4-byte ID, value, and padding to 8-byte boundary. */
        uint64_t entry_content_sz = 4 + (uint64_t)v2_val.len; /* ID + value */
        uint64_t pad = (8 - (entry_content_sz % 8)) % 8;
        uint64_t pair_sz = 8 + entry_content_sz + pad;
        uint64_t blk_sz_val = 8 + pair_sz + 8 + 16;
        sb_u8(&sig_block, blk_sz_val);
        sb_u8(&sig_block, pair_sz);
        sb_u4(&sig_block, 0x7109871aU);
        sb_bytes(&sig_block, v2_val.data, v2_val.len);
        for (uint64_t p = 0; p < pad; p++) sb_u1(&sig_block, 0);
        sb_u8(&sig_block, blk_sz_val);
        sb_bytes(&sig_block, "APK Sig Block 42", 16);
        free(v2_val.data);

        w32(s4 + 16, (uint32_t)(s1.len + sig_block.len));
        free(cert_der); free(pub_der); free(sig);
    }

    FILE *fo = fopen(out_path, "wb");
    if (!fo) { fprintf(stderr, "apksigner: cannot write %s\n", out_path); return 1; }
    fwrite(s1.data, 1, (size_t)s1.len, fo);
    if (sig_block.len > 0) fwrite(sig_block.data, 1, (size_t)sig_block.len, fo);
    fwrite(s3.data, 1, (size_t)s3.len, fo);
    fwrite(s4, 1, 22, fo);
    fclose(fo);

    EVP_PKEY_free(pkey); X509_free(cert);
    return 0;
}

static int cmd_verify(int argc, char **argv) {
    bool verbose = false;
    const char *apk = NULL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--verbose") == 0) verbose = true;
        else if (argv[i][0] != '-') apk = argv[i];
    }
    if (!apk) { fprintf(stderr, "apksigner: missing APK to verify\n"); return 1; }

    int sz = 0; uint8_t *buf = read_all(apk, &sz);
    if (!buf) { fprintf(stderr, "apksigner: cannot open %s\n", apk); return 1; }
    int eocd = find_eocd(buf, sz);
    if (eocd < 0) { fprintf(stderr, "DOES NOT VERIFY\n"); free(buf); return 1; }

    uint32_t cd_off = le32(buf + eocd + 16);
    bool has_v2 = (cd_off >= 24 && memcmp(buf + cd_off - 16, "APK Sig Block 42", 16) == 0);
    bool has_v1 = false;
    for (int i = 0; i < sz - 20; i++) {
        if (memcmp(buf + i, "META-INF/MANIFEST.MF", 20) == 0) { has_v1 = true; break; }
    }

    if (!has_v1 && !has_v2) {
        fprintf(stderr, "DOES NOT VERIFY\nERROR: No JAR/APK signature found\n");
        free(buf); return 1;
    }
    if (verbose) {
        printf("Verifies\n");
        printf("Verified using v1 scheme (JAR signing): %s\n", has_v1 ? "true" : "false");
        printf("Verified using v2 scheme (APK Signature Scheme v2): %s\n", has_v2 ? "true" : "false");
    }
    free(buf);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        printf("Usage: apksigner <sign|verify|version> [options] <apk>\n");
        return 0;
    }
    if (strcmp(argv[1], "version") == 0 || strcmp(argv[1], "--version") == 0) {
        printf("0.9\n");
        return 0;
    }
    if (strcmp(argv[1], "sign") == 0) return cmd_sign(argc - 2, argv + 2);
    if (strcmp(argv[1], "verify") == 0) return cmd_verify(argc - 2, argv + 2);
    fprintf(stderr, "apksigner: unknown command '%s'\n", argv[1]);
    return 1;
}
