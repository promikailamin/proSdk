/* deps.c - build.gradle subset, Maven dependency resolution, .jar/.aar libs, native .so packaging,
 * manifest merging. Included by gradle.c (shares its static helpers).
 *
 * Supported:
 *   - build.gradle / build.gradle.kts: minSdk, targetSdk, compileSdk, versionCode, versionName,
 *     applicationId, abiFilters, repositories (google/mavenCentral/mavenLocal/maven{url}),
 *     dependencies: implementation/api/compileOnly/runtimeOnly "g:a:v[@aar]", files(...), fileTree(dir:...)
 *   - Maven POM resolution: parent POMs, properties, dependencyManagement, BOM import, scopes,
 *     optional deps, version ranges (lower bound), highest-version-wins conflict resolution
 *   - Repositories: ~/.m2 cache, local file repos, remote http(s) via curl (Google Maven / Maven Central)
 *   - libs/*.jar, libs/*.aar, AAR contents (classes.jar, libs/*.jar, res, assets, jni/<abi>/*.so, manifest)
 *   - native libs: libs/<abi>/*.so, libs/*.so (ABI from ELF header), jniLibs/<abi>/*.so, AAR jni/
 *   - manifest merge (permissions, features, components) and library R.java generation
 */

#define MAXDEP 512
#define MAXNAT 512
#define MAXJARS 1024

typedef struct {
    char g[160], a[160], v[80], ext[8];
    char scope;          /* 'i' = implementation/api, 'o' = compileOnly, 'r' = runtimeOnly */
    int parent, depth;
    bool expanded, local;
    char file[1100];
    char dir[1100];
    char pkg[200];
} Dep;
static Dep g_dep[MAXDEP];
static int g_ndep = 0;

typedef struct { char src[1100]; char abi[24]; char name[160]; } Native;
static Native g_nat[MAXNAT];
static int g_nnat = 0;

static char g_cp_jars[MAXJARS][1100];   static int g_ncp = 0;     /* javac classpath */
static char g_dex_jars[MAXJARS][1100];  static int g_ndex = 0;    /* d8 inputs */
static char g_res_zips[256][1100];      static int g_nresz = 0;   /* compiled library resources */
static char g_lib_man[256][1100];       static int g_nlibman = 0; /* library manifests */
static char g_lib_pkg[256][200];
static char g_asset_dirs[256][1100];    static int g_nassets = 0;
static char g_repos[24][512];           static int g_nrepos = 0;
static bool g_offline = false, g_refresh = false, g_dep_failed = false;

typedef struct {
    char min_sdk[16], target_sdk[16], compile_sdk[16], version_code[16], version_name[64], app_id[200];
    char abi[8][24]; int nabi;
    char dirs[8][512]; int ndirs;
    char files[32][512]; int nfiles;
    struct { char g[160], a[160], v[80], ext[8]; char scope; } direct[128];
    int ndirect;
    char vars[64][2][128]; int nvars;
    char ns[200];
    char ks_file[512], ks_pass[96], ks_alias[96], key_pass[96];
    char modules[16][200]; int nmodules;
    char boms[8][400]; int nboms;
    char excl[32][2][160]; int nexcl;
} Cfg;
static Cfg *g_cfg_ptr = NULL;

/* ------------------------------------------------------------------ small helpers */
static char *slurp(const char *path, long *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    char *b = malloc((size_t)sz + 1);
    if (!b) { fclose(f); return NULL; }
    size_t rd = fread(b, 1, (size_t)sz, f);
    fclose(f);
    b[rd] = '\0';
    if (len) *len = (long)rd;
    return b;
}

static bool write_file(const char *path, const char *data, size_t n) {
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    fwrite(data, 1, n, f);
    fclose(f);
    return true;
}

static bool ends_with_s(const char *s, const char *suf) {
    size_t a = strlen(s), b = strlen(suf);
    return a >= b && strcmp(s + a - b, suf) == 0;
}

static const char *base_name(const char *p) {
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}

static void dirname_of(const char *p, char *out, size_t n) {
    snprintf(out, n, "%s", p);
    char *s = strrchr(out, '/');
    if (s) *s = '\0'; else snprintf(out, n, ".");
}

static void trim_inplace(char *s) {
    size_t n = strlen(s);
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == '\t')) s[--n] = '\0';
    size_t i = 0;
    while (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') i++;
    if (i) memmove(s, s + i, strlen(s + i) + 1);
}

static int run_quiet(char **argv) {
    pid_t pid = fork();
    if (pid == 0) {
        FILE *n = freopen("/dev/null", "w", stdout); (void)n;
        n = freopen("/dev/null", "w", stderr); (void)n;
        execvp(argv[0], argv);
        _exit(127);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}

/* ------------------------------------------------------------------ zip extraction (no external unzip) */
static bool unzip_all(const char *zip, const char *dest) {
    long sz = 0;
    uint8_t *b = (uint8_t *)slurp(zip, &sz);
    if (!b) return false;
    int eocd = -1;
    for (long i = sz - 22; i >= 0 && i >= sz - 65557; i--)
        if (le32(b + i) == 0x06054B50) { eocd = (int)i; break; }
    if (eocd < 0) { free(b); return false; }
    uint16_t n = le16(b + eocd + 10);
    uint32_t pos = le32(b + eocd + 16);
    for (uint16_t e = 0; e < n && (long)pos + 46 <= sz; e++) {
        uint16_t method = le16(b + pos + 10);
        uint32_t csz = le32(b + pos + 20), usz = le32(b + pos + 24);
        uint16_t fnl = le16(b + pos + 28), exl = le16(b + pos + 30), cml = le16(b + pos + 32);
        uint32_t lho = le32(b + pos + 42);
        char name[1024];
        bool skip = fnl == 0 || fnl >= sizeof(name);
        if (!skip) { memcpy(name, b + pos + 46, fnl); name[fnl] = '\0'; }
        pos += 46u + fnl + exl + cml;
        if (skip || strstr(name, "..") || name[0] == '/') continue;
        char out[2300];
        snprintf(out, sizeof(out), "%s/%s", dest, name);
        if (name[fnl - 1] == '/') { mkdir_p(out); continue; }
        char *sl = strrchr(out, '/');
        if (sl) { *sl = '\0'; mkdir_p(out); *sl = '/'; }
        uint32_t doff = lho + 30 + le16(b + lho + 26) + le16(b + lho + 28);
        uint8_t *raw = malloc(usz ? usz : 1);
        if (!raw) continue;
        if (method == 0) memcpy(raw, b + doff, usz < csz ? usz : csz);
        else if (method == 8) {
            z_stream zs; memset(&zs, 0, sizeof(zs));
            if (inflateInit2(&zs, -15) != Z_OK) { free(raw); continue; }
            zs.next_in = b + doff; zs.avail_in = csz; zs.next_out = raw; zs.avail_out = usz;
            int r = inflate(&zs, Z_FINISH);
            inflateEnd(&zs);
            if (r != Z_STREAM_END) { free(raw); continue; }
        } else { free(raw); continue; }
        write_file(out, (const char *)raw, usz);
        free(raw);
    }
    free(b);
    return true;
}

/* ------------------------------------------------------------------ APK: add stored entries */
typedef struct { char name[300]; uint8_t *data; uint32_t len; } ApkEntry;

static bool apk_add_entries(const char *apk_path, ApkEntry *ents, int nents) {
    if (nents <= 0) return true;
    long asz = 0;
    uint8_t *ab = (uint8_t *)slurp(apk_path, &asz);
    if (!ab) return false;
    int eocd = -1;
    for (long i = asz - 22; i >= 0 && i >= asz - 65557; i--)
        if (le32(ab + i) == 0x06054B50) { eocd = (int)i; break; }
    if (eocd < 0) { free(ab); return false; }
    uint16_t anent = le16(ab + eocd + 10);
    uint32_t cd_off = le32(ab + eocd + 16), cd_sz = le32(ab + eocd + 12);

    FILE *fo = fopen(apk_path, "wb");
    if (!fo) { free(ab); return false; }
    fwrite(ab, 1, cd_off, fo);
    uint32_t off = cd_off;
    uint32_t *offs = malloc(sizeof(uint32_t) * (size_t)nents);
    uint32_t *crcs = malloc(sizeof(uint32_t) * (size_t)nents);
    for (int i = 0; i < nents; i++) {
        size_t nl = strlen(ents[i].name);
        uint32_t crc = (uint32_t)crc32(0L, ents[i].data, ents[i].len);
        uint8_t lfh[30] = {0};
        w32(lfh, 0x04034B50); w16(lfh + 4, 20); w16(lfh + 8, 0);
        w32(lfh + 14, crc); w32(lfh + 18, ents[i].len); w32(lfh + 22, ents[i].len); w16(lfh + 26, (uint16_t)nl);
        fwrite(lfh, 1, 30, fo); fwrite(ents[i].name, 1, nl, fo); fwrite(ents[i].data, 1, ents[i].len, fo);
        offs[i] = off; crcs[i] = crc;
        off += 30u + (uint32_t)nl + ents[i].len;
    }
    uint32_t new_cd = off;
    fwrite(ab + cd_off, 1, cd_sz, fo);
    uint32_t added = 0;
    for (int i = 0; i < nents; i++) {
        size_t nl = strlen(ents[i].name);
        uint8_t cd[46] = {0};
        w32(cd, 0x02014B50); w16(cd + 4, 20); w16(cd + 6, 20);
        w32(cd + 16, crcs[i]); w32(cd + 20, ents[i].len); w32(cd + 24, ents[i].len);
        w16(cd + 28, (uint16_t)nl); w32(cd + 42, offs[i]);
        fwrite(cd, 1, 46, fo); fwrite(ents[i].name, 1, nl, fo);
        added += 46u + (uint32_t)nl;
    }
    uint8_t eo[22]; memcpy(eo, ab + eocd, 22);
    w16(eo + 8, (uint16_t)(anent + nents)); w16(eo + 10, (uint16_t)(anent + nents));
    w32(eo + 12, cd_sz + added); w32(eo + 16, new_cd);
    fwrite(eo, 1, 22, fo);
    fclose(fo);
    free(offs); free(crcs); free(ab);
    return true;
}

/* ------------------------------------------------------------------ native libraries */
static const char *KNOWN_ABIS[] = { "armeabi-v7a", "arm64-v8a", "x86", "x86_64", "armeabi", "riscv64", "mips", "mips64", NULL };

static bool is_known_abi(const char *s) {
    for (int i = 0; KNOWN_ABIS[i]; i++) if (strcmp(KNOWN_ABIS[i], s) == 0) return true;
    return false;
}

static const char *elf_abi(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    uint8_t h[20];
    size_t n = fread(h, 1, sizeof(h), f);
    fclose(f);
    if (n < 20 || memcmp(h, "\x7f" "ELF", 4) != 0) return NULL;
    int m = h[18] | (h[19] << 8);
    switch (m) {
        case 183: return "arm64-v8a";
        case 40:  return "armeabi-v7a";
        case 62:  return "x86_64";
        case 3:   return "x86";
        case 243: return "riscv64";
        default:  return NULL;
    }
}

static bool abi_allowed(const Cfg *cfg, const char *abi) {
    if (cfg->nabi == 0) return true;
    for (int i = 0; i < cfg->nabi; i++) if (strcmp(cfg->abi[i], abi) == 0) return true;
    return false;
}

static void add_native(const Cfg *cfg, const char *src, const char *abi) {
    if (!abi_allowed(cfg, abi)) return;
    const char *nm = base_name(src);
    for (int i = 0; i < g_nnat; i++)
        if (strcmp(g_nat[i].abi, abi) == 0 && strcmp(g_nat[i].name, nm) == 0) return;
    if (g_nnat >= MAXNAT) return;
    snprintf(g_nat[g_nnat].src, sizeof(g_nat[0].src), "%s", src);
    snprintf(g_nat[g_nnat].abi, sizeof(g_nat[0].abi), "%s", abi);
    snprintf(g_nat[g_nnat].name, sizeof(g_nat[0].name), "%s", nm);
    g_nnat++;
}

/* <dir>/<abi>/*.so */
static void scan_abi_dirs(const Cfg *cfg, const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!is_known_abi(de->d_name)) continue;
        char sub[1200]; snprintf(sub, sizeof(sub), "%s/%s", dir, de->d_name);
        DIR *d2 = opendir(sub);
        if (!d2) continue;
        struct dirent *e2;
        while ((e2 = readdir(d2)) != NULL) {
            if (!ends_with_s(e2->d_name, ".so")) continue;
            char so[1400]; snprintf(so, sizeof(so), "%s/%s", sub, e2->d_name);
            add_native(cfg, so, de->d_name);
        }
        closedir(d2);
    }
    closedir(d);
}

/* <dir>/*.so with the ABI taken from the ELF header */
static void scan_flat_so(const Cfg *cfg, const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!ends_with_s(de->d_name, ".so")) continue;
        char so[1400]; snprintf(so, sizeof(so), "%s/%s", dir, de->d_name);
        const char *abi = elf_abi(so);
        if (abi) add_native(cfg, so, abi);
        else LOG_INFO("  Skipping %s (cannot detect ABI; put it in %s/<abi>/)\n", so, dir);
    }
    closedir(d);
}

/* ------------------------------------------------------------------ jars / classpath */
static void add_cp_jar(const char *p) {
    for (int i = 0; i < g_ncp; i++) if (strcmp(g_cp_jars[i], p) == 0) return;
    if (g_ncp < MAXJARS) snprintf(g_cp_jars[g_ncp++], sizeof(g_cp_jars[0]), "%s", p);
}
static void add_dex_jar(const char *p) {
    for (int i = 0; i < g_ndex; i++) if (strcmp(g_dex_jars[i], p) == 0) return;
    if (g_ndex < MAXJARS) snprintf(g_dex_jars[g_ndex++], sizeof(g_dex_jars[0]), "%s", p);
}
static void add_jar(const char *p, char scope) {
    if (scope != 'r') add_cp_jar(p);
    if (scope != 'o') add_dex_jar(p);
}

/* ------------------------------------------------------------------ versions */
typedef struct { bool num; long n; char s[40]; } VSeg;

static int ver_split(const char *v, VSeg *out, int max) {
    int n = 0;
    const char *p = v;
    while (*p && n < max) {
        if (*p == '.' || *p == '-' || *p == '_' || *p == '+') { p++; continue; }
        VSeg *s = &out[n++];
        memset(s, 0, sizeof(*s));
        if (*p >= '0' && *p <= '9') {
            s->num = true; s->n = 0;
            while (*p >= '0' && *p <= '9') { s->n = s->n * 10 + (*p - '0'); p++; }
        } else {
            size_t k = 0;
            while (*p && *p != '.' && *p != '-' && *p != '_' && !(*p >= '0' && *p <= '9')) {
                if (k < sizeof(s->s) - 1) s->s[k++] = (char)((*p >= 'A' && *p <= 'Z') ? *p + 32 : *p);
                p++;
            }
            s->s[k] = '\0';
        }
    }
    return n;
}

static int qual_rank(const char *q) {
    if (!strcmp(q, "snapshot") || !strcmp(q, "dev")) return 0;
    if (!strcmp(q, "alpha") || !strcmp(q, "a")) return 1;
    if (!strcmp(q, "beta") || !strcmp(q, "b")) return 2;
    if (!strcmp(q, "m") || !strcmp(q, "milestone")) return 3;
    if (!strcmp(q, "rc") || !strcmp(q, "cr")) return 4;
    return 5; /* final, ga, release, unknown */
}

static int ver_cmp(const char *a, const char *b) {
    VSeg x[24], y[24];
    int nx = ver_split(a, x, 24), ny = ver_split(b, y, 24);
    for (int i = 0; i < nx || i < ny; i++) {
        if (i >= nx) { /* a is shorter */
            if (y[i].num) return y[i].n > 0 ? -1 : 0;
            return qual_rank(y[i].s) < 5 ? 1 : 0;
        }
        if (i >= ny) {
            if (x[i].num) return x[i].n > 0 ? 1 : 0;
            return qual_rank(x[i].s) < 5 ? -1 : 0;
        }
        if (x[i].num && y[i].num) { if (x[i].n != y[i].n) return x[i].n > y[i].n ? 1 : -1; }
        else if (x[i].num != y[i].num) return x[i].num ? 1 : -1;
        else {
            int rx = qual_rank(x[i].s), ry = qual_rank(y[i].s);
            if (rx != ry) return rx > ry ? 1 : -1;
            int c = strcmp(x[i].s, y[i].s);
            if (c) return c > 0 ? 1 : -1;
        }
    }
    return 0;
}

/* "[1.0,2.0)" -> "1.0"; "[1.5]" -> "1.5"; "1.+" -> "1" */
static void normalize_version(char *v) {
    if (v[0] == '[' || v[0] == '(') {
        char tmp[80]; size_t k = 0;
        for (const char *p = v + 1; *p && *p != ',' && *p != ']' && *p != ')' && k < sizeof(tmp) - 1; p++) tmp[k++] = *p;
        tmp[k] = '\0';
        if (!tmp[0]) { const char *c = strchr(v, ','); if (c) { k = 0; for (const char *p = c + 1; *p && *p != ']' && *p != ')' && k < sizeof(tmp) - 1; p++) tmp[k++] = *p; tmp[k] = '\0'; } }
        snprintf(v, 80, "%s", tmp);
    }
    size_t n = strlen(v);
    if (n >= 2 && v[n - 1] == '+' && v[n - 2] == '.') v[n - 2] = '\0';
    else if (n >= 1 && v[n - 1] == '+') v[n - 1] = '\0';
}

/* ------------------------------------------------------------------ repositories / fetching */
static void m2_root(char *out, size_t n) {
    const char *e = getenv("M2_REPO");
    if (e && e[0]) snprintf(out, n, "%s", e);
    else { const char *h = getenv("HOME"); snprintf(out, n, "%s/.m2/repository", h ? h : "."); }
}

static void add_repo(const char *r) {
    for (int i = 0; i < g_nrepos; i++) if (strcmp(g_repos[i], r) == 0) return;
    if (g_nrepos < 24) snprintf(g_repos[g_nrepos++], sizeof(g_repos[0]), "%s", r);
}

static void gav_rel(char *out, size_t n, const char *g, const char *a, const char *v, const char *ext) {
    char gp[200]; snprintf(gp, sizeof(gp), "%s", g);
    for (char *p = gp; *p; p++) if (*p == '.') *p = '/';
    snprintf(out, n, "%s/%s/%s/%s-%s.%s", gp, a, v, a, v, ext);
}

static bool fetch_artifact(const char *g, const char *a, const char *v, const char *ext, char *out, size_t on) {
    char rel[700], root[600], path[1400];
    gav_rel(rel, sizeof(rel), g, a, v, ext);
    m2_root(root, sizeof(root));
    snprintf(path, sizeof(path), "%s/%s", root, rel);
    if (file_exists(path) && !(g_refresh && !g_offline && 0)) { snprintf(out, on, "%s", path); return true; }
    for (int i = 0; i < g_nrepos; i++) {
        const char *r = g_repos[i];
        if (r[0] == '/' || strncmp(r, "file:", 5) == 0) {
            const char *base = strncmp(r, "file://", 7) == 0 ? r + 7 : (strncmp(r, "file:", 5) == 0 ? r + 5 : r);
            char p2[1400]; snprintf(p2, sizeof(p2), "%s/%s", base, rel);
            if (file_exists(p2)) { snprintf(out, on, "%s", p2); return true; }
        }
    }
    if (g_offline) return false;
    for (int i = 0; i < g_nrepos; i++) {
        const char *r = g_repos[i];
        if (strncmp(r, "http", 4) != 0) continue;
        char url[1400]; size_t rl = strlen(r);
        snprintf(url, sizeof(url), "%s%s%s", r, (rl && r[rl - 1] == '/') ? "" : "/", rel);
        char dir[1400]; dirname_of(path, dir, sizeof(dir)); mkdir_p(dir);
        char tmp[1500]; snprintf(tmp, sizeof(tmp), "%s.part", path);
        char *cargs[] = { "curl", "-fsSL", "--connect-timeout", "15", "--retry", "2", "-o", tmp, url, NULL };
        if (run_quiet(cargs) == 0 && file_size(tmp) > 0) {
            rename(tmp, path);
            LOG_INFO("  Downloaded %s\n", url);
            snprintf(out, on, "%s", path);
            return true;
        }
        remove(tmp);
    }
    return false;
}

/* ------------------------------------------------------------------ POM parsing */
typedef struct { char g[160], a[160], v[80], scope[16], type[16]; bool opt; } PD;
typedef struct {
    char g[160], a[160], v[80], pack[16];
    char pg[160], pa[160], pv[80];
    char pk[128][96]; char pval[128][256]; int np;
    PD mg[160]; int nmg;
    PD ds[96]; int nds;
} Pom;

static bool tag_text(const char *s, const char *tag, char *out, size_t n) {
    char open[80], close[80];
    snprintf(open, sizeof(open), "<%s>", tag);
    snprintf(close, sizeof(close), "</%s>", tag);
    const char *a = strstr(s, open);
    if (!a) { out[0] = '\0'; return false; }
    a += strlen(open);
    const char *b = strstr(a, close);
    if (!b) { out[0] = '\0'; return false; }
    size_t l = (size_t)(b - a);
    if (l >= n) l = n - 1;
    memcpy(out, a, l); out[l] = '\0';
    trim_inplace(out);
    return true;
}

static void blank_block(char *s, const char *tag) {
    char open[80], close[80];
    snprintf(open, sizeof(open), "<%s", tag);
    snprintf(close, sizeof(close), "</%s>", tag);
    char *p = s;
    while ((p = strstr(p, open)) != NULL) {
        char c = p[strlen(open)];
        if (c != '>' && c != ' ' && c != '\n' && c != '\t' && c != '/') { p += strlen(open); continue; }
        char *gt = strchr(p, '>');
        if (!gt) return;
        if (gt[-1] == '/') { memset(p, ' ', (size_t)(gt - p + 1)); p = gt + 1; continue; }
        char *e = strstr(gt, close);
        if (!e) return;
        e += strlen(close);
        memset(p, ' ', (size_t)(e - p));
        p = e;
    }
}

static void blank_comments(char *s) {
    char *p = s;
    while ((p = strstr(p, "<!--")) != NULL) {
        char *e = strstr(p, "-->");
        if (!e) { memset(p, ' ', strlen(p)); return; }
        e += 3;
        memset(p, ' ', (size_t)(e - p));
        p = e;
    }
}

static int parse_deps_block(const char *blk, PD *out, int max) {
    int n = 0;
    const char *p = blk;
    while (n < max) {
        const char *s = strstr(p, "<dependency>");
        if (!s) break;
        const char *e = strstr(s, "</dependency>");
        if (!e) break;
        size_t l = (size_t)(e - (s + 12));
        char *inner = malloc(l + 1);
        memcpy(inner, s + 12, l); inner[l] = '\0';
        blank_block(inner, "exclusions");
        PD *d = &out[n];
        memset(d, 0, sizeof(*d));
        char opt[16];
        tag_text(inner, "groupId", d->g, sizeof(d->g));
        tag_text(inner, "artifactId", d->a, sizeof(d->a));
        tag_text(inner, "version", d->v, sizeof(d->v));
        tag_text(inner, "scope", d->scope, sizeof(d->scope));
        tag_text(inner, "type", d->type, sizeof(d->type));
        tag_text(inner, "optional", opt, sizeof(opt));
        d->opt = strcmp(opt, "true") == 0;
        free(inner);
        n++;
        p = e + 13;
    }
    return n;
}

static void pom_subst(const Pom *pm, char *s, size_t n) {
    for (int pass = 0; pass < 8; pass++) {
        char *p = strstr(s, "${");
        if (!p) return;
        char *e = strchr(p, '}');
        if (!e) return;
        char key[120]; size_t kl = (size_t)(e - p - 2);
        if (kl >= sizeof(key)) return;
        memcpy(key, p + 2, kl); key[kl] = '\0';
        const char *val = NULL;
        for (int i = pm->np - 1; i >= 0; i--) if (strcmp(pm->pk[i], key) == 0) { val = pm->pval[i]; break; }
        if (!val) return;
        char tmp[512];
        snprintf(tmp, sizeof(tmp), "%.*s%s%s", (int)(p - s), s, val, e + 1);
        snprintf(s, n, "%s", tmp);
    }
}

static void pom_add_prop(Pom *pm, const char *k, const char *v) {
    if (pm->np < 128) {
        snprintf(pm->pk[pm->np], sizeof(pm->pk[0]), "%s", k);
        snprintf(pm->pval[pm->np], sizeof(pm->pval[0]), "%s", v);
        pm->np++;
    }
}

static Pom *load_pom(const char *g, const char *a, const char *v, int depth) {
    if (depth > 6) return NULL;
    char path[1400];
    if (!fetch_artifact(g, a, v, "pom", path, sizeof(path))) return NULL;
    char *xml = slurp(path, NULL);
    if (!xml) return NULL;
    blank_comments(xml);
    Pom *pm = calloc(1, sizeof(Pom));

    /* parent */
    const char *pa = strstr(xml, "<parent>");
    if (pa) {
        const char *pe = strstr(pa, "</parent>");
        if (pe) {
            size_t l = (size_t)(pe - pa);
            char *blk = malloc(l + 1); memcpy(blk, pa, l); blk[l] = '\0';
            tag_text(blk, "groupId", pm->pg, sizeof(pm->pg));
            tag_text(blk, "artifactId", pm->pa, sizeof(pm->pa));
            tag_text(blk, "version", pm->pv, sizeof(pm->pv));
            free(blk);
        }
        blank_block(xml, "parent");
    }
    /* properties */
    char *props = NULL;
    {
        char *ps = strstr(xml, "<properties>");
        char *pe = ps ? strstr(ps, "</properties>") : NULL;
        if (ps && pe) {
            size_t l = (size_t)(pe - ps - 12);
            props = malloc(l + 1); memcpy(props, ps + 12, l); props[l] = '\0';
        }
    }
    blank_block(xml, "properties");
    /* dependencyManagement */
    char *dmgmt = NULL;
    {
        char *ms = strstr(xml, "<dependencyManagement>");
        char *me = ms ? strstr(ms, "</dependencyManagement>") : NULL;
        if (ms && me) {
            size_t l = (size_t)(me - ms - 22);
            dmgmt = malloc(l + 1); memcpy(dmgmt, ms + 22, l); dmgmt[l] = '\0';
        }
    }
    blank_block(xml, "dependencyManagement");
    static const char *junk[] = { "build", "profiles", "reporting", "repositories", "pluginRepositories", "licenses",
        "developers", "scm", "organization", "issueManagement", "ciManagement", "contributors", "mailingLists",
        "distributionManagement", NULL };
    for (int i = 0; junk[i]; i++) blank_block(xml, junk[i]);

    /* top-level dependencies */
    char *dtxt = NULL;
    {
        char *ds = strstr(xml, "<dependencies>");
        char *de = ds ? strstr(ds, "</dependencies>") : NULL;
        if (ds && de) {
            size_t l = (size_t)(de - ds - 14);
            dtxt = malloc(l + 1); memcpy(dtxt, ds + 14, l); dtxt[l] = '\0';
        }
    }
    blank_block(xml, "dependencies");
    tag_text(xml, "groupId", pm->g, sizeof(pm->g));
    tag_text(xml, "artifactId", pm->a, sizeof(pm->a));
    tag_text(xml, "version", pm->v, sizeof(pm->v));
    tag_text(xml, "packaging", pm->pack, sizeof(pm->pack));
    if (!pm->g[0]) snprintf(pm->g, sizeof(pm->g), "%s", pm->pg[0] ? pm->pg : g);
    if (!pm->a[0]) snprintf(pm->a, sizeof(pm->a), "%s", a);
    if (!pm->v[0]) snprintf(pm->v, sizeof(pm->v), "%s", pm->pv[0] ? pm->pv : v);
    if (!pm->pack[0]) snprintf(pm->pack, sizeof(pm->pack), "jar");

    /* parent first so that child properties override */
    Pom *parent = NULL;
    if (pm->pa[0] && pm->pv[0]) {
        char pg2[160], pv2[80];
        snprintf(pg2, sizeof(pg2), "%s", pm->pg); snprintf(pv2, sizeof(pv2), "%s", pm->pv);
        parent = load_pom(pg2, pm->pa, pv2, depth + 1);
    }
    if (parent) {
        for (int i = 0; i < parent->np; i++) pom_add_prop(pm, parent->pk[i], parent->pval[i]);
    }
    pom_add_prop(pm, "project.version", pm->v); pom_add_prop(pm, "pom.version", pm->v); pom_add_prop(pm, "version", pm->v);
    pom_add_prop(pm, "project.groupId", pm->g); pom_add_prop(pm, "pom.groupId", pm->g);
    pom_add_prop(pm, "project.artifactId", pm->a);
    if (pm->pv[0]) { pom_add_prop(pm, "project.parent.version", pm->pv); pom_add_prop(pm, "parent.version", pm->pv); }
    if (props) {
        const char *p = props;
        while ((p = strchr(p, '<')) != NULL) {
            if (p[1] == '/' || p[1] == '!') { p++; continue; }
            const char *gt = strchr(p, '>');
            if (!gt) break;
            char key[96]; size_t kl = (size_t)(gt - p - 1);
            if (kl >= sizeof(key) || gt[-1] == '/') { p = gt + 1; continue; }
            memcpy(key, p + 1, kl); key[kl] = '\0';
            char close[110]; snprintf(close, sizeof(close), "</%s>", key);
            const char *ce = strstr(gt, close);
            if (!ce) { p = gt + 1; continue; }
            char val[256]; size_t vl = (size_t)(ce - gt - 1);
            if (vl >= sizeof(val)) vl = sizeof(val) - 1;
            memcpy(val, gt + 1, vl); val[vl] = '\0';
            trim_inplace(val);
            pom_add_prop(pm, key, val);
            p = ce + strlen(close);
        }
        free(props);
    }

    /* dependencyManagement (own first, then BOM imports, then parent's) */
    if (dmgmt) {
        PD tmp[160];
        int n = parse_deps_block(dmgmt, tmp, 160);
        for (int i = 0; i < n; i++) {
            pom_subst(pm, tmp[i].g, sizeof(tmp[i].g)); pom_subst(pm, tmp[i].a, sizeof(tmp[i].a)); pom_subst(pm, tmp[i].v, sizeof(tmp[i].v));
            if (strcmp(tmp[i].scope, "import") == 0 && strcmp(tmp[i].type, "pom") == 0) {
                Pom *bom = load_pom(tmp[i].g, tmp[i].a, tmp[i].v, depth + 1);
                if (bom) {
                    for (int k = 0; k < bom->nmg && pm->nmg < 160; k++) pm->mg[pm->nmg++] = bom->mg[k];
                    free(bom);
                }
            } else if (pm->nmg < 160) pm->mg[pm->nmg++] = tmp[i];
        }
        free(dmgmt);
    }
    if (parent) {
        for (int k = 0; k < parent->nmg && pm->nmg < 160; k++) pm->mg[pm->nmg++] = parent->mg[k];
    }
    if (dtxt) {
        pm->nds = parse_deps_block(dtxt, pm->ds, 96);
        free(dtxt);
    }
    for (int i = 0; i < pm->nds; i++) {
        PD *d = &pm->ds[i];
        pom_subst(pm, d->g, sizeof(d->g)); pom_subst(pm, d->a, sizeof(d->a)); pom_subst(pm, d->v, sizeof(d->v));
        if (!d->v[0]) {
            for (int k = 0; k < pm->nmg; k++)
                if (!strcmp(pm->mg[k].g, d->g) && !strcmp(pm->mg[k].a, d->a)) { snprintf(d->v, sizeof(d->v), "%s", pm->mg[k].v); break; }
        }
        pom_subst(pm, d->v, sizeof(d->v));
        normalize_version(d->v);
    }
    free(parent);
    free(xml);
    return pm;
}

/* ------------------------------------------------------------------ BOM / platform() and exclusions */
static PD g_mg[512];
static int g_nmg = 0;

static void load_bom(const char *coord) {
    char buf[400]; snprintf(buf, sizeof(buf), "%s", coord);
    char *c1 = strchr(buf, ':'); if (!c1) return;
    char *c2 = strchr(c1 + 1, ':'); if (!c2) return;
    *c1 = '\0'; *c2 = '\0';
    Pom *pm = load_pom(buf, c1 + 1, c2 + 1, 0);
    if (!pm) { LOG_INFO("  Cannot load BOM %s\n", coord); return; }
    for (int i = 0; i < pm->nmg && g_nmg < 512; i++) g_mg[g_nmg++] = pm->mg[i];
    LOG_INFO("  BOM %s (%d managed versions)\n", coord, pm->nmg);
    free(pm);
}

static const char *managed_version(const char *g, const char *a) {
    for (int i = 0; i < g_nmg; i++) if (!strcmp(g_mg[i].g, g) && !strcmp(g_mg[i].a, a) && g_mg[i].v[0]) return g_mg[i].v;
    return NULL;
}

static bool is_excluded(const char *g, const char *a) {
    if (!g_cfg_ptr) return false;
    for (int i = 0; i < g_cfg_ptr->nexcl; i++) {
        const char *eg = g_cfg_ptr->excl[i][0], *em = g_cfg_ptr->excl[i][1];
        if ((!eg[0] || !strcmp(eg, g)) && (!em[0] || !strcmp(em, a))) return true;
    }
    return false;
}

/* ------------------------------------------------------------------ resolution */
static int find_dep(const char *g, const char *a) {
    for (int i = 0; i < g_ndep; i++) if (!strcmp(g_dep[i].g, g) && !strcmp(g_dep[i].a, a)) return i;
    return -1;
}

static char merge_scope(char a, char b) {
    if (a == b) return a;
    return 'i'; /* compileOnly + runtimeOnly (or anything + implementation) => both */
}

static int add_dep(const char *g, const char *a, const char *v, const char *ext_hint, char scope, int parent, int depth) {
    if (depth > 14) return -1;
    int idx = find_dep(g, a);
    bool reexpand = false;
    if (idx >= 0) {
        Dep *d = &g_dep[idx];
        if (ver_cmp(v, d->v) > 0) { snprintf(d->v, sizeof(d->v), "%s", v); d->expanded = false; d->file[0] = '\0'; reexpand = true; }
        char ns = merge_scope(d->scope, scope);
        if (ns != d->scope) { d->scope = ns; if (d->expanded && ns != 'o') d->expanded = false, reexpand = true; }
        if (d->expanded && !reexpand) return idx;
    } else {
        if (g_ndep >= MAXDEP) { fprintf(stderr, "  Too many dependencies (max %d)\n", MAXDEP); return -1; }
        idx = g_ndep++;
        Dep *d = &g_dep[idx];
        memset(d, 0, sizeof(*d));
        snprintf(d->g, sizeof(d->g), "%s", g); snprintf(d->a, sizeof(d->a), "%s", a); snprintf(d->v, sizeof(d->v), "%s", v);
        d->scope = scope; d->parent = parent; d->depth = depth;
    }
    Dep *d = &g_dep[idx];
    d->expanded = true;

    Pom *pm = load_pom(d->g, d->a, d->v, 0);
    const char *ext = ext_hint && ext_hint[0] ? ext_hint : (pm && !strcmp(pm->pack, "aar") ? "aar" : "jar");
    if (pm && !strcmp(pm->pack, "pom") && !(ext_hint && ext_hint[0])) ext = "";
    snprintf(d->ext, sizeof(d->ext), "%s", ext);
    if (!pm) {
        if (!ext[0]) ext = "jar";
        LOG_INFO("  No POM for %s:%s:%s (using artifact only, no transitive dependencies)\n", d->g, d->a, d->v);
        snprintf(d->ext, sizeof(d->ext), "%s", ext);
    }
    if (d->ext[0]) {
        if (!fetch_artifact(d->g, d->a, d->v, d->ext, d->file, sizeof(d->file))) {
            /* aar declared as jar etc: try the other type */
            const char *alt = strcmp(d->ext, "aar") == 0 ? "jar" : "aar";
            if (!ext_hint[0] && fetch_artifact(d->g, d->a, d->v, alt, d->file, sizeof(d->file))) snprintf(d->ext, sizeof(d->ext), "%s", alt);
            else {
                fprintf(stderr, "  FAILED to resolve %s:%s:%s (%s) - not in %s%s\n", d->g, d->a, d->v, d->ext,
                        g_nrepos ? "configured repositories" : "any repository", g_offline ? " (offline mode)" : "");
                g_dep_failed = true;
                d->file[0] = '\0';
            }
        }
    }
    if (pm && d->scope != 'o') {
        for (int i = 0; i < pm->nds; i++) {
            PD *c = &pm->ds[i];
            if (c->opt) continue;
            if (!c->v[0]) { const char *mv = managed_version(c->g, c->a); if (mv) snprintf(c->v, sizeof(c->v), "%s", mv); }
            if (is_excluded(c->g, c->a)) continue;
            if (!strcmp(c->scope, "test") || !strcmp(c->scope, "provided") || !strcmp(c->scope, "system") || !strcmp(c->scope, "import")) continue;
            if (!c->g[0] || !c->a[0] || !c->v[0]) {
                if (c->g[0] && c->a[0]) LOG_INFO("  Skipping %s:%s (no version in POM of %s:%s)\n", c->g, c->a, d->g, d->a);
                continue;
            }
            const char *cext = !strcmp(c->type, "aar") ? "aar" : "";
            if (!strcmp(c->type, "pom")) cext = "";
            char cs = d->scope;
            add_dep(c->g, c->a, c->v, cext, cs, idx, depth + 1);
            /* a re-resolved dependency may have changed index ordering: fine */
        }
    }
    free(pm);
    return idx;
}

/* ------------------------------------------------------------------ AAR processing */
static bool dir_has_files(const char *dir) {
    char **f = NULL; int n = 0, cap = 0;
    find_files_ext(dir, "", &f, &n, &cap);
    for (int i = 0; i < n; i++) free(f[i]);
    free(f);
    return n > 0;
}

static void manifest_package(const char *path, char *out, size_t n) {
    out[0] = '\0';
    char *t = slurp(path, NULL);
    if (!t) return;
    char *p = strstr(t, "package=\"");
    if (p) {
        p += 9;
        char *e = strchr(p, '"');
        if (e) { size_t l = (size_t)(e - p); if (l >= n) l = n - 1; memcpy(out, p, l); out[l] = '\0'; }
    }
    free(t);
}

static void process_aar(Dep *d, const Cfg *cfg, const char *aapt2) {
    char name[400];
    snprintf(name, sizeof(name), "%s_%s_%s", d->g, d->a, d->v);
    for (char *p = name; *p; p++) if (*p == '/' || *p == ':') *p = '_';
    snprintf(d->dir, sizeof(d->dir), "build/deps/%s", name);
    char marker[1300]; snprintf(marker, sizeof(marker), "%s/.extracted", d->dir);
    if (!file_exists(marker) || g_refresh) {
        mkdir_p(d->dir);
        if (!unzip_all(d->file, d->dir)) { fprintf(stderr, "  Cannot extract %s\n", d->file); g_dep_failed = true; return; }
        write_file(marker, "ok", 2);
    }
    char p[1400];
    snprintf(p, sizeof(p), "%s/classes.jar", d->dir);
    if (file_exists(p)) add_jar(p, d->scope);
    char **jars = NULL; int nj = 0, jc = 0;
    snprintf(p, sizeof(p), "%s/libs", d->dir);
    find_files_ext(p, ".jar", &jars, &nj, &jc);
    for (int i = 0; i < nj; i++) { add_jar(jars[i], d->scope); free(jars[i]); }
    free(jars);

    if (d->scope != 'o') {
        snprintf(p, sizeof(p), "%s/res", d->dir);
        if (dir_exists(p) && dir_has_files(p) && g_nresz < 256) {
            snprintf(g_res_zips[g_nresz], sizeof(g_res_zips[0]), "build/deps/%s.res.zip", name);
            char *c_args[] = { (char *)aapt2, "compile", "--dir", p, "-o", g_res_zips[g_nresz], NULL };
            if (run_cmd(c_args, false) == 0) g_nresz++;
            else { fprintf(stderr, "  aapt2 failed to compile resources of %s\n", d->a); g_dep_failed = true; }
        }
        snprintf(p, sizeof(p), "%s/assets", d->dir);
        if (dir_exists(p) && g_nassets < 256) snprintf(g_asset_dirs[g_nassets++], sizeof(g_asset_dirs[0]), "%s", p);
        snprintf(p, sizeof(p), "%s/jni", d->dir);
        scan_abi_dirs(cfg, p);
        snprintf(p, sizeof(p), "%s/AndroidManifest.xml", d->dir);
        if (file_exists(p) && g_nlibman < 256) {
            manifest_package(p, d->pkg, sizeof(d->pkg));
            snprintf(g_lib_man[g_nlibman], sizeof(g_lib_man[0]), "%s", p);
            snprintf(g_lib_pkg[g_nlibman], sizeof(g_lib_pkg[0]), "%s", d->pkg);
            g_nlibman++;
        }
    }
}

static void process_resolved(const Cfg *cfg, const char *aapt2) {
    for (int i = 0; i < g_ndep; i++) {
        Dep *d = &g_dep[i];
        if (!d->file[0]) continue;
        if (!strcmp(d->ext, "jar")) add_jar(d->file, d->scope);
        else if (!strcmp(d->ext, "aar")) process_aar(d, cfg, aapt2);
    }
}

/* ------------------------------------------------------------------ local libs */
static void scan_local_libs(const Cfg *cfg, const char *module_dir, const char *aapt2) {
    char dirs[10][700]; int nd = 0;
    snprintf(dirs[nd++], sizeof(dirs[0]), "%s/libs", module_dir);
    for (int i = 0; i < cfg->ndirs && nd < 10; i++) snprintf(dirs[nd++], sizeof(dirs[0]), "%s/%s", module_dir, cfg->dirs[i]);
    for (int k = 0; k < nd; k++) {
        DIR *d = opendir(dirs[k]);
        if (!d) continue;
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            char full[1500]; snprintf(full, sizeof(full), "%s/%s", dirs[k], de->d_name);
            if (ends_with_s(de->d_name, ".jar")) {
                add_jar(full, 'i');
                LOG_INFO("  jar : %s\n", full);
            } else if (ends_with_s(de->d_name, ".aar") && g_ndep < MAXDEP) {
                Dep *dd = &g_dep[g_ndep++];
                memset(dd, 0, sizeof(*dd));
                snprintf(dd->g, sizeof(dd->g), "local"); snprintf(dd->a, sizeof(dd->a), "%.*s", (int)(strlen(de->d_name) - 4), de->d_name);
                snprintf(dd->v, sizeof(dd->v), "0"); snprintf(dd->ext, sizeof(dd->ext), "aar");
                dd->scope = 'i'; dd->parent = -1; dd->local = true; dd->expanded = true;
                snprintf(dd->file, sizeof(dd->file), "%s", full);
                LOG_INFO("  aar : %s\n", full);
                process_aar(dd, cfg, aapt2);
            }
        }
        closedir(d);
        scan_flat_so(cfg, dirs[k]);
        scan_abi_dirs(cfg, dirs[k]);
    }
    for (int i = 0; i < cfg->nfiles; i++) {
        char full[1200]; snprintf(full, sizeof(full), "%s/%s", module_dir, cfg->files[i]);
        if (!file_exists(full)) snprintf(full, sizeof(full), "%s", cfg->files[i]);
        if (!file_exists(full)) { printf("  files(): %s not found\n", cfg->files[i]); continue; }
        if (ends_with_s(full, ".jar")) { add_jar(full, 'i'); LOG_INFO("  jar : %s\n", full); }
        else if (ends_with_s(full, ".aar") && g_ndep < MAXDEP) {
            Dep *dd = &g_dep[g_ndep++];
            memset(dd, 0, sizeof(*dd));
            snprintf(dd->g, sizeof(dd->g), "local"); snprintf(dd->a, sizeof(dd->a), "%.*s", (int)(strlen(base_name(full)) - 4), base_name(full));
            snprintf(dd->v, sizeof(dd->v), "0"); snprintf(dd->ext, sizeof(dd->ext), "aar");
            dd->scope = 'i'; dd->parent = -1; dd->local = true; dd->expanded = true;
            snprintf(dd->file, sizeof(dd->file), "%s", full);
            process_aar(dd, cfg, aapt2);
        } else if (ends_with_s(full, ".so")) {
            const char *abi = elf_abi(full);
            if (abi) add_native(cfg, full, abi);
        }
    }
    char jl[800];
    snprintf(jl, sizeof(jl), "%s/jniLibs", module_dir); scan_abi_dirs(cfg, jl);
    snprintf(jl, sizeof(jl), "%s/src/main/jniLibs", module_dir); scan_abi_dirs(cfg, jl);
    if (strcmp(module_dir, ".") != 0) { snprintf(jl, sizeof(jl), "src/main/jniLibs"); scan_abi_dirs(cfg, jl); }
}

/* ------------------------------------------------------------------ build.gradle(.kts) subset */
static const char *gv_lookup(const Cfg *cfg, const char *name) {
    for (int i = cfg->nvars - 1; i >= 0; i--) if (!strcmp(cfg->vars[i][0], name)) return cfg->vars[i][1];
    return NULL;
}

/* replace $name / ${name} / ${a.b.name} using simple variable assignments found in the script */
static void gv_interpolate(const Cfg *cfg, char *s, size_t n) {
    for (int pass = 0; pass < 6; pass++) {
        char *p = strchr(s, '$');
        if (!p) return;
        char key[96]; size_t kl = 0; char *end;
        if (p[1] == '{') {
            end = strchr(p, '}');
            if (!end) return;
            const char *k0 = p + 2; const char *dot = k0;
            for (const char *q = k0; q < end; q++) if (*q == '.') dot = q + 1;
            kl = (size_t)(end - dot);
            if (kl >= sizeof(key)) return;
            memcpy(key, dot, kl); key[kl] = '\0';
            end++;
        } else {
            end = p + 1;
            while ((*end >= 'a' && *end <= 'z') || (*end >= 'A' && *end <= 'Z') || (*end >= '0' && *end <= '9') || *end == '_') end++;
            kl = (size_t)(end - (p + 1));
            if (!kl || kl >= sizeof(key)) return;
            memcpy(key, p + 1, kl); key[kl] = '\0';
        }
        const char *val = gv_lookup(cfg, key);
        if (!val) return;
        char tmp[512];
        snprintf(tmp, sizeof(tmp), "%.*s%s%s", (int)(p - s), s, val, end);
        snprintf(s, n, "%s", tmp);
    }
}

static bool gv_key(const char *line, const char *key, char *out, size_t n) {
    size_t kl = strlen(key);
    const char *p = line;
    while ((p = strstr(p, key)) != NULL) {
        bool lb = (p == line) || !((p[-1] >= 'a' && p[-1] <= 'z') || (p[-1] >= 'A' && p[-1] <= 'Z') || (p[-1] >= '0' && p[-1] <= '9') || p[-1] == '_');
        char c = p[kl];
        bool rb = !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_');
        if (lb && rb) {
            const char *q = p + kl;
            while (*q == ' ' || *q == '\t' || *q == '=' || *q == '(') q++;
            if (*q == '"' || *q == '\'') q++;
            size_t k = 0;
            while (*q && *q != '"' && *q != '\'' && *q != ' ' && *q != ')' && *q != ',' && *q != '\n' && *q != '\r' && *q != '}' && *q != '\t' && k < n - 1) out[k++] = *q++;
            out[k] = '\0';
            return k > 0;
        }
        p += kl;
    }
    return false;
}

static int quoted_strings(const char *line, char out[][512], int max) {
    int n = 0;
    const char *p = line;
    while (*p && n < max) {
        if (*p == '"' || *p == '\'') {
            char q = *p++;
            size_t k = 0;
            while (*p && *p != q && k < 511) out[n][k++] = *p++;
            out[n][k] = '\0';
            if (*p == q) p++;
            n++;
        } else p++;
    }
    return n;
}

static void cfg_add_direct(Cfg *cfg, const char *coord, char scope) {
    if (cfg->ndirect >= 128) return;
    char buf[400]; snprintf(buf, sizeof(buf), "%s", coord);
    gv_interpolate(cfg, buf, sizeof(buf));
    char *ext = strchr(buf, '@');
    char extbuf[8] = "";
    if (ext) { snprintf(extbuf, sizeof(extbuf), "%s", ext + 1); *ext = '\0'; }
    char *c1 = strchr(buf, ':');
    if (!c1) return;
    char *c2 = strchr(c1 + 1, ':');
    *c1 = '\0';
    char *a = c1 + 1, *v = "";
    if (c2) { *c2 = '\0'; v = c2 + 1; char *c3 = strchr(v, ':'); if (c3) *c3 = '\0'; /* drop classifier */ }
    int i = cfg->ndirect++;
    snprintf(cfg->direct[i].g, sizeof(cfg->direct[i].g), "%s", buf);
    snprintf(cfg->direct[i].a, sizeof(cfg->direct[i].a), "%s", a);
    snprintf(cfg->direct[i].v, sizeof(cfg->direct[i].v), "%s", v);
    snprintf(cfg->direct[i].ext, sizeof(cfg->direct[i].ext), "%s", extbuf);
    cfg->direct[i].scope = scope;
    normalize_version(cfg->direct[i].v);
}

static bool parse_build_gradle(Cfg *cfg, const char *path) {
    char *txt = slurp(path, NULL);
    if (!txt) return false;
    /* pass 1: variables */
    for (char *line = txt; line && *line; ) {
        char *nl = strchr(line, '\n');
        char save = 0;
        if (nl) { save = *nl; *nl = '\0'; }
        char ln[1024]; snprintf(ln, sizeof(ln), "%s", line);
        char *cm = strstr(ln, "//"); if (cm && !(cm > ln && cm[-1] == ':')) *cm = '\0';
        const char *eq = strchr(ln, '=');
        if (eq && cfg->nvars < 64 && !strstr(ln, "==")) {
            char name[100]; size_t k = 0;
            const char *q = eq - 1;
            while (q >= ln && (*q == ' ' || *q == '\t')) q--;
            const char *e = q;
            while (q >= ln && ((*q >= 'a' && *q <= 'z') || (*q >= 'A' && *q <= 'Z') || (*q >= '0' && *q <= '9') || *q == '_')) q--;
            k = (size_t)(e - q);
            if (k > 0 && k < sizeof(name)) {
                memcpy(name, q + 1, k); name[k] = '\0';
                char val[128]; size_t vk = 0;
                const char *v = eq + 1;
                while (*v == ' ' || *v == '\t') v++;
                if (*v == '"' || *v == '\'') {
                    char qc = *v++;
                    while (*v && *v != qc && vk < sizeof(val) - 1) val[vk++] = *v++;
                    val[vk] = '\0';
                    if (vk) { snprintf(cfg->vars[cfg->nvars][0], 128, "%s", name); snprintf(cfg->vars[cfg->nvars][1], 128, "%s", val); cfg->nvars++; }
                }
            }
        }
        if (nl) { *nl = save; line = nl + 1; } else break;
    }
    /* pass 2: settings / dependencies / repositories */
    for (char *line = txt; line && *line; ) {
        char *nl = strchr(line, '\n');
        char save = 0;
        if (nl) { save = *nl; *nl = '\0'; }
        char ln[1024]; snprintf(ln, sizeof(ln), "%s", line);
        char *cm = strstr(ln, "//"); if (cm && !(cm > ln && cm[-1] == ':')) *cm = '\0';
        char val[200];
        if (gv_key(ln, "minSdkVersion", val, sizeof(val)) || gv_key(ln, "minSdk", val, sizeof(val))) { gv_interpolate(cfg, val, sizeof(val)); snprintf(cfg->min_sdk, sizeof(cfg->min_sdk), "%s", val); }
        if (gv_key(ln, "targetSdkVersion", val, sizeof(val)) || gv_key(ln, "targetSdk", val, sizeof(val))) { gv_interpolate(cfg, val, sizeof(val)); snprintf(cfg->target_sdk, sizeof(cfg->target_sdk), "%s", val); }
        if (gv_key(ln, "compileSdkVersion", val, sizeof(val)) || gv_key(ln, "compileSdk", val, sizeof(val))) { gv_interpolate(cfg, val, sizeof(val)); snprintf(cfg->compile_sdk, sizeof(cfg->compile_sdk), "%s", val); }
        if (gv_key(ln, "versionCode", val, sizeof(val))) snprintf(cfg->version_code, sizeof(cfg->version_code), "%s", val);
        if (gv_key(ln, "versionName", val, sizeof(val))) snprintf(cfg->version_name, sizeof(cfg->version_name), "%s", val);
        if (gv_key(ln, "applicationId", val, sizeof(val))) snprintf(cfg->app_id, sizeof(cfg->app_id), "%s", val);
        if (gv_key(ln, "namespace", val, sizeof(val))) { gv_interpolate(cfg, val, sizeof(val)); snprintf(cfg->ns, sizeof(cfg->ns), "%s", val); }
        {
            char qs[4][512];
            if (strstr(ln, "storeFile") && quoted_strings(ln, qs, 4) > 0) snprintf(cfg->ks_file, sizeof(cfg->ks_file), "%s", qs[0]);
            if (strstr(ln, "storePassword") && quoted_strings(ln, qs, 4) > 0) snprintf(cfg->ks_pass, sizeof(cfg->ks_pass), "%s", qs[0]);
            if (strstr(ln, "keyAlias") && quoted_strings(ln, qs, 4) > 0) snprintf(cfg->ks_alias, sizeof(cfg->ks_alias), "%s", qs[0]);
            if (strstr(ln, "keyPassword") && quoted_strings(ln, qs, 4) > 0) snprintf(cfg->key_pass, sizeof(cfg->key_pass), "%s", qs[0]);
            if (strstr(ln, "exclude") && (strstr(ln, "group") || strstr(ln, "module")) && cfg->nexcl < 32) {
                int n = quoted_strings(ln, qs, 4);
                const char *gp = strstr(ln, "group"), *mp = strstr(ln, "module");
                char g2[160] = "", m2[160] = "";
                if (gp && mp && n >= 2) {
                    if (gp < mp) { snprintf(g2, sizeof(g2), "%s", qs[0]); snprintf(m2, sizeof(m2), "%s", qs[1]); }
                    else { snprintf(m2, sizeof(m2), "%s", qs[0]); snprintf(g2, sizeof(g2), "%s", qs[1]); }
                } else if (gp && n >= 1) snprintf(g2, sizeof(g2), "%s", qs[0]);
                else if (mp && n >= 1) snprintf(m2, sizeof(m2), "%s", qs[0]);
                if (g2[0] || m2[0]) {
                    snprintf(cfg->excl[cfg->nexcl][0], 160, "%s", g2); snprintf(cfg->excl[cfg->nexcl][1], 160, "%s", m2);
                    cfg->nexcl++;
                }
            }
        }
        if (strstr(ln, "abiFilters")) {
            char qs[8][512]; int n = quoted_strings(ln, qs, 8);
            for (int i = 0; i < n && cfg->nabi < 8; i++) snprintf(cfg->abi[cfg->nabi++], sizeof(cfg->abi[0]), "%s", qs[i]);
        }
        /* repositories */
        if (strstr(ln, "google()")) add_repo("https://dl.google.com/dl/android/maven2");
        if (strstr(ln, "mavenCentral()")) add_repo("https://repo1.maven.org/maven2");
        if (strstr(ln, "mavenLocal()")) { char r[600]; m2_root(r, sizeof(r)); add_repo(r); }
        if (strstr(ln, "jcenter()")) add_repo("https://repo1.maven.org/maven2");
        {
            const char *u = strstr(ln, "url");
            if (!u) u = strstr(ln, "maven(");
            if (u && !strstr(ln, "dependencies")) {
                char qs[4][512]; int n = quoted_strings(u, qs, 4);
                if (n > 0 && (strncmp(qs[0], "http", 4) == 0 || qs[0][0] == '/' || strncmp(qs[0], "file:", 5) == 0)) add_repo(qs[0]);
            }
        }
        /* dependencies: first word is the configuration */
        const char *w = ln; while (*w == ' ' || *w == '\t') w++;
        char conf[48]; size_t ck = 0;
        while (((*w >= 'a' && *w <= 'z') || (*w >= 'A' && *w <= 'Z')) && ck < sizeof(conf) - 1) conf[ck++] = *w++;
        conf[ck] = '\0';
        char scope = 0;
        if (!strcmp(conf, "implementation") || !strcmp(conf, "api") || !strcmp(conf, "compile") || !strcmp(conf, "releaseImplementation")) scope = 'i';
        else if (!strcmp(conf, "compileOnly")) scope = 'o';
        else if (!strcmp(conf, "runtimeOnly") || !strcmp(conf, "runtime")) scope = 'r';
        else if (!strcmp(conf, "kapt") || !strcmp(conf, "annotationProcessor") || !strcmp(conf, "ksp"))
            printf("  '%s' (annotation processing) is not supported - ignored\n", conf);
        if (scope && (*w == ' ' || *w == '(' || *w == '\t')) {
            if (strstr(w, "files(") || strstr(w, "fileTree(")) {
                char qs[16][512]; int n = quoted_strings(w, qs, 16);
                if (strstr(w, "fileTree(")) {
                    for (int i = 0; i < n; i++)
                        if (!strcmp(qs[i], "dir") && i + 1 < n && cfg->ndirs < 8) snprintf(cfg->dirs[cfg->ndirs++], sizeof(cfg->dirs[0]), "%s", qs[i + 1]);
                        else if (i == 0 && strstr(w, "fileTree(\"") && cfg->ndirs < 8 && strchr(qs[0], '/') == NULL && strcmp(qs[0], "dir") != 0) { /* fileTree("libs") */ snprintf(cfg->dirs[cfg->ndirs++], sizeof(cfg->dirs[0]), "%s", qs[0]); }
                } else {
                    for (int i = 0; i < n && cfg->nfiles < 32; i++) snprintf(cfg->files[cfg->nfiles++], sizeof(cfg->files[0]), "%s", qs[i]);
                }
            } else if (strstr(w, "project(")) {
                char qs[2][512];
                if (quoted_strings(w, qs, 2) > 0 && cfg->nmodules < 16) {
                    char *m = qs[0]; while (*m == ':') m++;
                    for (char *c = m; *c; c++) if (*c == ':') *c = '/';
                    bool dup = false;
                    for (int k = 0; k < cfg->nmodules; k++) if (!strcmp(cfg->modules[k], m)) dup = true;
                    if (!dup) snprintf(cfg->modules[cfg->nmodules++], sizeof(cfg->modules[0]), "%s", m);
                }
            } else if (strstr(w, "latform(")) {
                char qs[2][512];
                if (quoted_strings(w, qs, 2) > 0 && cfg->nboms < 8) { snprintf(cfg->boms[cfg->nboms], sizeof(cfg->boms[0]), "%s", qs[0]); gv_interpolate(cfg, cfg->boms[cfg->nboms], sizeof(cfg->boms[0])); cfg->nboms++; }
            } else {
                char qs[4][512]; int n = quoted_strings(w, qs, 4);
                if (n > 0 && strchr(qs[0], ':')) cfg_add_direct(cfg, qs[0], scope);
            }
        }
        if (nl) { *nl = save; line = nl + 1; } else break;
    }
    free(txt);
    return true;
}

/* ------------------------------------------------------------------ manifest merge */
static const char *elem_end(const char *p) {
    /* p points at '<' of an element; returns pointer just past the end of the element */
    const char *gt = p;
    char q = 0;
    while (*gt) {
        if (q) { if (*gt == q) q = 0; }
        else if (*gt == '"' || *gt == '\'') q = *gt;
        else if (*gt == '>') break;
        gt++;
    }
    if (!*gt) return NULL;
    if (gt[-1] == '/') return gt + 1;
    char name[80]; size_t k = 0;
    const char *n = p + 1;
    while (*n && *n != ' ' && *n != '>' && *n != '\n' && *n != '\t' && *n != '\r' && k < sizeof(name) - 1) name[k++] = *n++;
    name[k] = '\0';
    char open[90], close[90];
    snprintf(open, sizeof(open), "<%s", name);
    snprintf(close, sizeof(close), "</%s>", name);
    int depth = 1;
    const char *s = gt + 1;
    while (*s && depth > 0) {
        const char *no = strstr(s, open);
        const char *nc = strstr(s, close);
        if (!nc) return NULL;
        if (no && no < nc && (no[strlen(open)] == ' ' || no[strlen(open)] == '>' || no[strlen(open)] == '\n' || no[strlen(open)] == '/')) {
            const char *g2 = strchr(no, '>');
            if (g2 && g2[-1] == '/') { s = g2 + 1; continue; }
            depth++; s = no + strlen(open);
        } else { depth--; s = nc + strlen(close); }
    }
    return s;
}

static void strip_tools_attrs(char *s) {
    char *p;
    while ((p = strstr(s, "tools:")) != NULL) {
        char *a = p;
        while (a > s && (a[-1] == ' ' || a[-1] == '\n' || a[-1] == '\t')) a--;
        char *q = strchr(p, '"');
        if (!q) break;
        q = strchr(q + 1, '"');
        if (!q) break;
        memmove(a, q + 1, strlen(q + 1) + 1);
    }
}

static void str_replace_one(char *s, size_t n, const char *from, const char *to) {
    char *p;
    while ((p = strstr(s, from)) != NULL) {
        char *tmp = malloc(strlen(s) + strlen(to) + 1);
        snprintf(tmp, strlen(s) + strlen(to) + 1, "%.*s%s%s", (int)(p - s), s, to, p + strlen(from));
        snprintf(s, n, "%s", tmp);
        free(tmp);
        if (strlen(to) == 0) continue;
        break;
    }
}

static bool name_present(const char *merged, const char *name) {
    char pat[600]; snprintf(pat, sizeof(pat), "android:name=\"%s\"", name);
    return strstr(merged, pat) != NULL;
}

static char *insert_at(char *text, const char *where, const char *frag) {
    size_t off = (size_t)(where - text);
    size_t nl = strlen(text) + strlen(frag) + 4;
    char *out = malloc(nl);
    snprintf(out, nl, "%.*s%s\n%s", (int)off, text, frag, text + off);
    free(text);
    return out;
}

static bool merge_manifests(const char *app_manifest, const char *out_path, char *app_pkg, size_t pkgn) {
    char *merged = slurp(app_manifest, NULL);
    if (!merged) return false;
    if (!app_pkg[0]) manifest_package(app_manifest, app_pkg, pkgn);
    for (int m = 0; m < g_nlibman; m++) {
        char *lt = slurp(g_lib_man[m], NULL);
        if (!lt) continue;
        const char *pkg = g_lib_pkg[m];
        /* top-level declarations: uses-permission, uses-permission-sdk-23, uses-feature */
        static const char *top[] = { "uses-permission-sdk-23", "uses-permission", "uses-feature", NULL };
        for (int t = 0; top[t]; t++) {
            char open[64]; snprintf(open, sizeof(open), "<%s ", top[t]);
            const char *p = lt;
            while ((p = strstr(p, open)) != NULL) {
                const char *e = elem_end(p);
                if (!e) break;
                char frag[1024]; size_t fl = (size_t)(e - p);
                if (fl >= sizeof(frag)) { p = e; continue; }
                memcpy(frag, p, fl); frag[fl] = '\0';
                str_replace_one(frag, sizeof(frag), "${applicationId}", app_pkg);
                char nm[300] = "";
                const char *np = strstr(frag, "android:name=\"");
                if (np) { np += 14; const char *q = strchr(np, '"'); if (q && (size_t)(q - np) < sizeof(nm)) { memcpy(nm, np, (size_t)(q - np)); nm[q - np] = '\0'; } }
                if (nm[0] && !name_present(merged, nm)) {
                    strip_tools_attrs(frag);
                    const char *app = strstr(merged, "<application");
                    if (app) merged = insert_at(merged, strstr(merged, "<application"), frag);
                }
                p = e;
            }
        }
        /* application children */
        const char *as = strstr(lt, "<application");
        if (as) {
            const char *astart_end = strchr(as, '>');
            if (astart_end && astart_end[-1] != '/') {
                const char *aend = strstr(astart_end, "</application>");
                const char *p = astart_end + 1;
                while (aend && p < aend) {
                    const char *lt_pos = strchr(p, '<');
                    if (!lt_pos || lt_pos >= aend) break;
                    if (lt_pos[1] == '!') { const char *ce = strstr(lt_pos, "-->"); p = ce ? ce + 3 : aend; continue; }
                    const char *e = elem_end(lt_pos);
                    if (!e || e > aend + 1) break;
                    char tag[40]; size_t k = 0; const char *tn = lt_pos + 1;
                    while (*tn && *tn != ' ' && *tn != '>' && *tn != '/' && *tn != '\n' && k < sizeof(tag) - 1) tag[k++] = *tn++;
                    tag[k] = '\0';
                    bool is_class = !strcmp(tag, "activity") || !strcmp(tag, "activity-alias") || !strcmp(tag, "service") || !strcmp(tag, "receiver") || !strcmp(tag, "provider");
                    bool is_other = !strcmp(tag, "meta-data") || !strcmp(tag, "uses-library") || !strcmp(tag, "uses-native-library");
                    if (is_class || is_other) {
                        size_t fl = (size_t)(e - lt_pos);
                        char *frag = malloc(fl * 2 + 800);
                        memcpy(frag, lt_pos, fl); frag[fl] = '\0';
                        char *np = strstr(frag, "android:name=\"");
                        char full[400] = "";
                        if (np) {
                            np += 14;
                            char *q = strchr(np, '"');
                            if (q && (size_t)(q - np) < sizeof(full)) { memcpy(full, np, (size_t)(q - np)); full[q - np] = '\0'; }
                            if (is_class && full[0]) {
                                char fixed[500];
                                if (full[0] == '.') snprintf(fixed, sizeof(fixed), "%s%s", pkg, full);
                                else if (!strchr(full, '.')) snprintf(fixed, sizeof(fixed), "%s.%s", pkg, full);
                                else snprintf(fixed, sizeof(fixed), "%s", full);
                                char from[420], to[520];
                                snprintf(from, sizeof(from), "android:name=\"%s\"", full);
                                snprintf(to, sizeof(to), "android:name=\"%s\"", fixed);
                                str_replace_one(frag, fl * 2 + 800, from, to);
                                snprintf(full, sizeof(full), "%s", fixed);
                            }
                        }
                        str_replace_one(frag, fl * 2 + 800, "${applicationId}", app_pkg);
                        strip_tools_attrs(frag);
                        if (full[0] && !name_present(merged, full)) {
                            char *close = strstr(merged, "</application>");
                            if (close) merged = insert_at(merged, close, frag);
                        }
                        free(frag);
                    }
                    p = e;
                }
            }
        }
        free(lt);
    }
    mkdir_p("build/merged");
    bool ok = write_file(out_path, merged, strlen(merged));
    free(merged);
    return ok;
}

/* ------------------------------------------------------------------ library R.java */
typedef struct { char *type, *name, *val; } RSym;

static int rsym_key_cmp(const char *ta, const char *na, const char *tb, const char *nb) {
    int c = strcmp(ta, tb);
    return c ? c : strcmp(na, nb);
}
static int rsym_cmp(const void *x, const void *y) {
    const RSym *a = x, *b = y;
    return rsym_key_cmp(a->type, a->name, b->type, b->name);
}
static void r_ident(const char *in, char *out, size_t n) {
    size_t k = 0;
    for (; *in && k + 1 < n; in++) out[k++] = (isalnum((unsigned char)*in) || *in == '_' || *in == '$') ? *in : '_';
    out[k] = '\0';
}

/* Library R classes hold only the symbols the library itself declares (its R.txt), with the final
 * ids from the app's R.java - like AGP. Libraries without an R.txt fall back to a full copy. */
static void generate_lib_r(const char *app_pkg) {
    char app_dir[400]; snprintf(app_dir, sizeof(app_dir), "%s", app_pkg);
    for (char *p = app_dir; *p; p++) if (*p == '.') *p = '/';
    char src[700]; snprintf(src, sizeof(src), "build/gen/%s/R.java", app_dir);
    char *rtxt = slurp(src, NULL);
    if (!rtxt) return;
    const char *pk = strstr(rtxt, "package ");
    const char *pe = pk ? strchr(pk, ';') : NULL;
    if (!pe) { free(rtxt); return; }

    /* parse the app R.java: entries in file order */
    int ncap = 4096, nsym = 0;
    RSym *sym = malloc((size_t)ncap * sizeof(RSym));
    char curtype[128] = "";
    for (char *ln = strtok((char *)(pe + 1), "\n"); ln; ln = strtok(NULL, "\n")) {
        char *c = strstr(ln, "public static final class ");
        if (c) { c += 26; char *e = strchr(c, ' '); if (e) { *e = '\0'; snprintf(curtype, sizeof(curtype), "%s", c); } continue; }
        c = strstr(ln, "public static final int ");
        if (!c || !curtype[0]) continue;
        c += 24;
        char *eq = strstr(c, " = ");
        if (!eq) continue;
        *eq = '\0';
        char *v = eq + 3; char *sc = strchr(v, ';'); if (sc) *sc = '\0';
        if (nsym >= ncap) { ncap *= 2; sym = realloc(sym, (size_t)ncap * sizeof(RSym)); }
        sym[nsym].type = strdup(curtype); sym[nsym].name = strdup(c); sym[nsym].val = strdup(v);
        nsym++;
    }

    int made = 0;
    for (int i = 0; i < g_nlibman; i++) {
        const char *lp = g_lib_pkg[i];
        if (!lp[0] || !strcmp(lp, app_pkg)) continue;
        bool dup = false;
        for (int k = 0; k < i; k++) if (!strcmp(g_lib_pkg[k], lp)) dup = true;
        if (dup) continue;

        /* union of the R.txt files of every library sharing this package */
        RSym *want = NULL; int nw = 0, wcap = 0; bool have_txt = false;
        for (int m = i; m < g_nlibman; m++) {
            if (strcmp(g_lib_pkg[m], lp)) continue;
            char rt[1300]; snprintf(rt, sizeof(rt), "%s", g_lib_man[m]);
            char *sl = strrchr(rt, '/'); if (!sl) continue;
            snprintf(sl, sizeof(rt) - (size_t)(sl - rt), "/R.txt");
            char *t = slurp(rt, NULL);
            if (!t) continue;
            have_txt = true;
            for (char *ln = strtok(t, "\n"); ln; ln = strtok(NULL, "\n")) {
                char kind[16], ty[128], nm[512];
                if (sscanf(ln, "%15s %127s %511s", kind, ty, nm) != 3 || strcmp(kind, "int")) continue;
                char sn[512]; r_ident(nm, sn, sizeof(sn));
                if (nw >= wcap) { wcap = wcap ? wcap * 2 : 1024; want = realloc(want, (size_t)wcap * sizeof(RSym)); }
                want[nw].type = strdup(ty); want[nw].name = strdup(sn); want[nw].val = NULL; nw++;
            }
            free(t);
        }
        if (nw > 1) qsort(want, (size_t)nw, sizeof(RSym), rsym_cmp);

        char dir[500]; snprintf(dir, sizeof(dir), "build/gen/%s", lp);
        for (char *p = dir + 10; *p; p++) if (*p == '.') *p = '/';
        mkdir_p(dir);
        char out[700]; snprintf(out, sizeof(out), "%s/R.java", dir);
        FILE *fo = fopen(out, "w");
        if (fo) {
            fprintf(fo, "package %s;\n\npublic final class R {\n", lp);
            const char *open_type = NULL;
            for (int k = 0; k < nsym; k++) {
                if (have_txt) {
                    RSym key = { sym[k].type, sym[k].name, NULL };
                    if (!bsearch(&key, want, (size_t)nw, sizeof(RSym), rsym_cmp)) continue;
                }
                if (!open_type || strcmp(open_type, sym[k].type)) {
                    if (open_type) fprintf(fo, "    }\n");
                    fprintf(fo, "    public static final class %s {\n", sym[k].type);
                    open_type = sym[k].type;
                }
                fprintf(fo, "        public static final int %s = %s;\n", sym[k].name, sym[k].val);
            }
            if (open_type) fprintf(fo, "    }\n");
            fprintf(fo, "}\n");
            fclose(fo);
            made++;
        }
        for (int k = 0; k < nw; k++) { free(want[k].type); free(want[k].name); }
        free(want);
    }
    if (made) LOG_INFO("  Generated R.java for %d library package(s)\n", made);
    for (int k = 0; k < nsym; k++) { free(sym[k].type); free(sym[k].name); free(sym[k].val); }
    free(sym); free(rtxt);
}

/* ------------------------------------------------------------------ driver pieces */
static void print_tree(void) {
    for (int i = 0; i < g_ndep; i++) {
        Dep *d = &g_dep[i];
        if (d->local) continue;
        printf("  ");
        for (int k = 0; k < d->depth; k++) printf("|    ");
        printf("+--- %s:%s:%s", d->g, d->a, d->v);
        printf(" (%s%s%s)", d->scope == 'o' ? "compileOnly" : (d->scope == 'r' ? "runtimeOnly" : "implementation"),
               d->ext[0] ? ", " : "", d->ext);
        if (!d->file[0] && d->ext[0]) printf(" FAILED");
        printf("\n");
    }
}

static void init_default_repos(void) {
    char r[600]; m2_root(r, sizeof(r));
    add_repo(r);
    const char *extra = getenv("GRADLE_REPOS"); /* colon separated extra repositories (paths or URLs) */
    if (extra && extra[0]) {
        char *copy = strdup(extra);
        char *save = NULL;
        /* URLs contain ':', so use ';' as the separator */
        for (char *t = strtok_r(copy, ";", &save); t; t = strtok_r(NULL, ";", &save)) add_repo(t);
        free(copy);
    }
}

/* ------------------------------------------------------------------ local library modules: project(':lib') */
typedef struct { char dir[300]; char java[700]; char res[700]; char man[700]; char assets[700]; char ns[200]; Cfg *cfg; } Module;
static Module g_mod[16];
static int g_nmod = 0;

static void deps_add_direct(Cfg *cfg) {
    bool any_remote = false;
    for (int i = 0; i < g_nrepos; i++) if (strncmp(g_repos[i], "http", 4) == 0) any_remote = true;
    if (!any_remote && (cfg->ndirect > 0 || cfg->nboms > 0)) {
        add_repo("https://dl.google.com/dl/android/maven2");
        add_repo("https://repo1.maven.org/maven2");
    }
    for (int i = 0; i < cfg->nboms; i++) load_bom(cfg->boms[i]);
    for (int i = 0; i < cfg->ndirect; i++) {
        if (!cfg->direct[i].v[0]) {
            const char *mv = managed_version(cfg->direct[i].g, cfg->direct[i].a);
            if (mv) snprintf(cfg->direct[i].v, sizeof(cfg->direct[i].v), "%s", mv);
            else { LOG_INFO("  %s:%s has no version and no BOM manages it - skipped\n", cfg->direct[i].g, cfg->direct[i].a); continue; }
        }
        add_dep(cfg->direct[i].g, cfg->direct[i].a, cfg->direct[i].v, cfg->direct[i].ext, cfg->direct[i].scope, -1, 0);
    }
}

static void module_discover(const char *path) {
    for (int i = 0; i < g_nmod; i++) if (!strcmp(g_mod[i].dir, path)) return;
    if (g_nmod >= 16) return;
    if (!dir_exists(path)) { fprintf(stderr, "  project directory '%s' not found\n", path); g_dep_failed = true; return; }
    Module *m = &g_mod[g_nmod++];
    memset(m, 0, sizeof(*m));
    snprintf(m->dir, sizeof(m->dir), "%s", path);
    m->cfg = calloc(1, sizeof(Cfg));
    char bg[400];
    snprintf(bg, sizeof(bg), "%s/build.gradle", path);
    if (!file_exists(bg)) snprintf(bg, sizeof(bg), "%s/build.gradle.kts", path);
    if (file_exists(bg)) parse_build_gradle(m->cfg, bg);
    char base[400];
    snprintf(base, sizeof(base), "%s/src/main", path);
    if (!dir_exists(base)) snprintf(base, sizeof(base), "%s", path);
    snprintf(m->java, sizeof(m->java), "%s/java", base);
    if (!dir_exists(m->java)) snprintf(m->java, sizeof(m->java), "%s/src", path);
    snprintf(m->res, sizeof(m->res), "%s/res", base);
    snprintf(m->man, sizeof(m->man), "%s/AndroidManifest.xml", base);
    snprintf(m->assets, sizeof(m->assets), "%s/assets", base);
    if (m->cfg->ns[0]) snprintf(m->ns, sizeof(m->ns), "%s", m->cfg->ns);
    else manifest_package(m->man, m->ns, sizeof(m->ns));
    LOG_INFO("  :%s (package %s)\n", path, m->ns[0] ? m->ns : "?");
    deps_add_direct(m->cfg);
    for (int i = 0; i < m->cfg->nmodules; i++) module_discover(m->cfg->modules[i]);
}

static void module_process(Module *m, const char *aapt2) {
    if (dir_exists(m->res) && dir_has_files(m->res) && g_nresz < 256) {
        char name[300]; snprintf(name, sizeof(name), "%s", m->dir);
        for (char *p = name; *p; p++) if (*p == '/') *p = '_';
        snprintf(g_res_zips[g_nresz], sizeof(g_res_zips[0]), "build/deps/module_%s.res.zip", name);
        char *c_args[] = { (char *)aapt2, "compile", "--dir", m->res, "-o", g_res_zips[g_nresz], NULL };
        if (run_cmd(c_args, false) == 0) g_nresz++; else { g_dep_failed = true; return; }
    }
    if (dir_exists(m->assets) && g_nassets < 256) snprintf(g_asset_dirs[g_nassets++], sizeof(g_asset_dirs[0]), "%s", m->assets);
    if (file_exists(m->man) && g_nlibman < 256) {
        snprintf(g_lib_man[g_nlibman], sizeof(g_lib_man[0]), "%s", m->man);
        snprintf(g_lib_pkg[g_nlibman], sizeof(g_lib_pkg[0]), "%s", m->ns);
        g_nlibman++;
    }
    scan_local_libs(m->cfg, m->dir, aapt2);
}

/* BuildConfig.java for the app package (like AGP) */
static void gen_buildconfig(const char *pkg, const char *app_id, const char *variant, const char *vcode, const char *vname) {
    char dir[500]; snprintf(dir, sizeof(dir), "build/gen/%s", pkg);
    for (char *p = dir + 10; *p; p++) if (*p == '.') *p = '/';
    mkdir_p(dir);
    char out[600]; snprintf(out, sizeof(out), "%s/BuildConfig.java", dir);
    char src[1500];
    snprintf(src, sizeof(src),
        "package %s;\n\npublic final class BuildConfig {\n"
        "    public static final boolean DEBUG = %s;\n"
        "    public static final String APPLICATION_ID = \"%s\";\n"
        "    public static final String BUILD_TYPE = \"%s\";\n"
        "    public static final int VERSION_CODE = %d;\n"
        "    public static final String VERSION_NAME = \"%s\";\n}\n",
        pkg, strcmp(variant, "debug") == 0 ? "true" : "false", app_id[0] ? app_id : pkg, variant,
        vcode && vcode[0] ? atoi(vcode) : 1, vname && vname[0] ? vname : "1.0");
    write_file(out, src, strlen(src));
}

static void resolve_all(Cfg *cfg, const char *module_dir, const char *aapt2) {
    g_cfg_ptr = cfg;
    deps_add_direct(cfg);
    for (int i = 0; i < cfg->nmodules; i++) module_discover(cfg->modules[i]);
    process_resolved(cfg, aapt2);
    for (int i = 0; i < g_nmod; i++) module_process(&g_mod[i], aapt2);
    scan_local_libs(cfg, module_dir, aapt2);
}
