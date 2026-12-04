#include "d8.h"
#include <time.h>

D8Opts g_d8_opts;

void *d8_malloc(size_t sz) {
    void *p = malloc(sz ? sz : 1);
    if (!p) { fprintf(stderr, "d8: out of memory\n"); exit(1); }
    return p;
}
void *d8_calloc(size_t n, size_t sz) {
    void *p = calloc(n ? n : 1, sz ? sz : 1);
    if (!p) { fprintf(stderr, "d8: out of memory\n"); exit(1); }
    return p;
}
void *d8_realloc(void *p, size_t sz) {
    void *q = realloc(p, sz ? sz : 1);
    if (!q) { fprintf(stderr, "d8: out of memory\n"); exit(1); }
    return q;
}
char *d8_strdup(const char *s) {
    if (!s) return NULL;
    size_t l = strlen(s);
    char *p = d8_malloc(l + 1);
    memcpy(p, s, l + 1);
    return p;
}
char *d8_strndup(const char *s, size_t n) {
    char *p = d8_malloc(n + 1);
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

void dbuf_init(DBuf *b) { b->cap = 512; b->len = 0; b->data = d8_malloc((size_t)b->cap); }
void dbuf_u1(DBuf *b, uint8_t v) {
    if (b->len + 1 > b->cap) { b->cap *= 2; b->data = d8_realloc(b->data, (size_t)b->cap); }
    b->data[b->len++] = v;
}
void dbuf_u2(DBuf *b, uint16_t v) {
    dbuf_u1(b, (uint8_t)(v & 0xFF));
    dbuf_u1(b, (uint8_t)(v >> 8));
}
void dbuf_u4(DBuf *b, uint32_t v) {
    dbuf_u1(b, (uint8_t)(v & 0xFF));
    dbuf_u1(b, (uint8_t)((v >> 8) & 0xFF));
    dbuf_u1(b, (uint8_t)((v >> 16) & 0xFF));
    dbuf_u1(b, (uint8_t)(v >> 24));
}
void dbuf_uleb128(DBuf *b, uint32_t v) {
    do {
        uint8_t byte = (uint8_t)(v & 0x7F);
        v >>= 7;
        if (v != 0) byte |= 0x80;
        dbuf_u1(b, byte);
    } while (v != 0);
}
void dbuf_sleb128(DBuf *b, int32_t v) {
    bool more = true;
    while (more) {
        uint8_t byte = (uint8_t)(v & 0x7F);
        v >>= 7;
        if ((v == 0 && (byte & 0x40) == 0) || (v == -1 && (byte & 0x40) != 0)) more = false;
        else byte |= 0x80;
        dbuf_u1(b, byte);
    }
}
void dbuf_bytes(DBuf *b, const void *p, int n) {
    if (n <= 0) return;
    if (b->len + n > b->cap) {
        while (b->len + n > b->cap) b->cap *= 2;
        b->data = d8_realloc(b->data, (size_t)b->cap);
    }
    memcpy(b->data + b->len, p, (size_t)n);
    b->len += n;
}
void dbuf_align4(DBuf *b) { while (b->len & 3) dbuf_u1(b, 0); }

static const char *dex_version_for_api(int api) {
    if (api >= 35) return "041";
    if (api >= 30) return "040";
    if (api >= 28) return "039";
    if (api >= 26) return "038";
    if (api >= 24) return "037";
    return "035";
}

/* --- Package/Class/Method/Field Name Randomizer & Obfuscator --- */
static uint32_t xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x ? x : 0x12345678;
    return *state;
}

static void gen_rand_ident(uint32_t *rng, char *buf, int len) {
    static const char FIRST[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    static const char REST[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    buf[0] = FIRST[xorshift32(rng) % (sizeof(FIRST) - 1)];
    for (int i = 1; i < len; i++) {
        buf[i] = REST[xorshift32(rng) % (sizeof(REST) - 1)];
    }
    buf[len] = '\0';
}

typedef struct { char *old_name; char *new_name; } NameMap;

static bool is_kept_class(const char *cls) {
    for (int i = 0; i < g_d8_opts.nkeep; i++) {
        if (strcmp(g_d8_opts.keep_classes[i], cls) == 0) return true;
    }
    return false;
}

static const char *lookup_map(NameMap *m, int n, const char *old_s) {
    for (int i = 0; i < n; i++) {
        if (strcmp(m[i].old_name, old_s) == 0) return m[i].new_name;
    }
    return NULL;
}

static char *rewrite_desc(const char *desc, NameMap *cls_map, int ncls) {
    DBuf b; dbuf_init(&b);
    const char *p = desc;
    while (*p) {
        if (*p == 'L') {
            const char *semi = strchr(p, ';');
            if (semi) {
                char *iname = d8_strndup(p + 1, (size_t)(semi - (p + 1)));
                const char *mapped = lookup_map(cls_map, ncls, iname);
                dbuf_u1(&b, 'L');
                const char *use = mapped ? mapped : iname;
                dbuf_bytes(&b, use, (int)strlen(use));
                dbuf_u1(&b, ';');
                free(iname);
                p = semi + 1;
                continue;
            }
        }
        dbuf_u1(&b, (uint8_t)*p++);
    }
    dbuf_u1(&b, 0);
    return (char *)b.data;
}

void obfuscate_classes(JvmClass **classes, int nclasses) {
    if (!g_d8_opts.obfuscate && !g_d8_opts.randomize_pkg && !g_d8_opts.repackage_prefix) return;

    uint32_t rng = g_d8_opts.rand_seed ? g_d8_opts.rand_seed : (uint32_t)time(NULL);
    NameMap *cls_map = d8_calloc((size_t)nclasses, sizeof(NameMap));
    int ncls = 0;

    FILE *mapf = g_d8_opts.pg_map_output ? fopen(g_d8_opts.pg_map_output, "w") : NULL;

    for (int i = 0; i < nclasses; i++) {
        JvmClass *jc = classes[i];
        if (is_kept_class(jc->this_class)) continue;
        char new_cls[512];
        if (g_d8_opts.repackage_prefix && g_d8_opts.repackage_prefix[0]) {
            char cn[16]; gen_rand_ident(&rng, cn, 6);
            snprintf(new_cls, sizeof(new_cls), "%s/%s", g_d8_opts.repackage_prefix, cn);
        } else if (g_d8_opts.randomize_pkg) {
            char p1[16], p2[16], cn[16];
            gen_rand_ident(&rng, p1, 4);
            gen_rand_ident(&rng, p2, 4);
            gen_rand_ident(&rng, cn, 6);
            snprintf(new_cls, sizeof(new_cls), "%s/%s/%s", p1, p2, cn);
        } else {
            const char *sl = strrchr(jc->this_class, '/');
            char cn[16]; gen_rand_ident(&rng, cn, 6);
            if (sl) snprintf(new_cls, sizeof(new_cls), "%.*s/%s", (int)(sl - jc->this_class), jc->this_class, cn);
            else snprintf(new_cls, sizeof(new_cls), "%s", cn);
        }
        cls_map[ncls].old_name = d8_strdup(jc->this_class);
        cls_map[ncls].new_name = d8_strdup(new_cls);
        ncls++;
    }

    for (int i = 0; i < nclasses; i++) {
        JvmClass *jc = classes[i];
        const char *mapped_self = lookup_map(cls_map, ncls, jc->this_class);
        if (mapf) {
            fprintf(mapf, "%s -> %s:\n", jc->this_class, mapped_self ? mapped_self : jc->this_class);
        }
        if (mapped_self) { free(jc->this_class); jc->this_class = d8_strdup(mapped_self); }
        if (jc->super_class) {
            const char *ms = lookup_map(cls_map, ncls, jc->super_class);
            if (ms) { free(jc->super_class); jc->super_class = d8_strdup(ms); }
        }
        for (int k = 0; k < jc->ninterfaces; k++) {
            const char *mi = lookup_map(cls_map, ncls, jc->interfaces[k]);
            if (mi) { free(jc->interfaces[k]); jc->interfaces[k] = d8_strdup(mi); }
        }
        for (int k = 0; k < jc->nfields; k++) {
            char *nd = rewrite_desc(jc->fields[k].desc, cls_map, ncls);
            free(jc->fields[k].desc); jc->fields[k].desc = nd;
            if (g_d8_opts.obfuscate) {
                char fn[12]; gen_rand_ident(&rng, fn, 4);
                if (mapf) fprintf(mapf, "    %s %s -> %s\n", jc->fields[k].desc, jc->fields[k].name, fn);
                free(jc->fields[k].name); jc->fields[k].name = d8_strdup(fn);
            }
        }
        for (int k = 0; k < jc->nmethods; k++) {
            char *nd = rewrite_desc(jc->methods[k].desc, cls_map, ncls);
            free(jc->methods[k].desc); jc->methods[k].desc = nd;
            if (g_d8_opts.obfuscate &&
                jc->methods[k].name[0] != '<' &&
                strcmp(jc->methods[k].name, "main") != 0 &&
                strcmp(jc->methods[k].name, "toString") != 0) {
                char mn[12]; gen_rand_ident(&rng, mn, 5);
                if (mapf) fprintf(mapf, "    %s %s -> %s\n", jc->methods[k].desc, jc->methods[k].name, mn);
                free(jc->methods[k].name); jc->methods[k].name = d8_strdup(mn);
            }
        }
        /* Rewrite Constant Pool class & descriptor strings */
        for (int c = 1; c < jc->cp_count; c++) {
            if (jc->cp[c].tag == 1 && jc->cp[c].utf8) {
                const char *mc = lookup_map(cls_map, ncls, jc->cp[c].utf8);
                if (mc) {
                    free(jc->cp[c].utf8); jc->cp[c].utf8 = d8_strdup(mc);
                } else if (strchr(jc->cp[c].utf8, ';')) {
                    char *nd = rewrite_desc(jc->cp[c].utf8, cls_map, ncls);
                    free(jc->cp[c].utf8); jc->cp[c].utf8 = nd;
                }
            }
        }
    }
    if (mapf) fclose(mapf);
    for (int i = 0; i < ncls; i++) { free(cls_map[i].old_name); free(cls_map[i].new_name); }
    free(cls_map);
}

static void collect_args(int argc, char **argv, char ***out_args, int *out_n) {
    int cap = 64, n = 0;
    char **res = d8_malloc((size_t)cap * sizeof(char *));
    for (int i = 0; i < argc; i++) {
        if (argv[i][0] == '@' && argv[i][1] != '\0') {
            FILE *f = fopen(argv[i] + 1, "rb");
            if (!f) { fprintf(stderr, "Error: File not found: %s\n", argv[i] + 1); exit(1); }
            fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
            char *txt = d8_malloc((size_t)sz + 1);
            size_t rd = fread(txt, 1, (size_t)sz, f); txt[rd] = '\0'; fclose(f);
            char *p = txt;
            while (*p) {
                while (*p && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) p++;
                if (!*p) break;
                char *start = p;
                if (*p == '"' || *p == '\'') {
                    char q = *p++; start = p;
                    while (*p && *p != q) p++;
                    if (*p) *p++ = '\0';
                } else {
                    while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') p++;
                    if (*p) *p++ = '\0';
                }
                if (n + 1 >= cap) { cap *= 2; res = d8_realloc(res, (size_t)cap * sizeof(char *)); }
                res[n++] = d8_strdup(start);
            }
            free(txt);
        } else {
            if (n + 1 >= cap) { cap *= 2; res = d8_realloc(res, (size_t)cap * sizeof(char *)); }
            res[n++] = d8_strdup(argv[i]);
        }
    }
    *out_args = res;
    *out_n = n;
}

static void print_usage(void) {
    printf(
        "Usage: d8 [options] [@<argfile>] <input-files>\n"
        " where <input-files> are any combination of dex, class, zip, or jar files.\n"
        "\n"
        " options:\n"
        "  --debug                     Compile with debugging information (default).\n"
        "  --release                   Compile without debugging information.\n"
        "  --output <file>             File or directory where to output dex files.\n"
        "  --lib <file>                Add library resource.\n"
        "  --classpath <file>          Add classpath resource.\n"
        "  --min-api <number>          Minimum Android API level compatibility, default: 1.\n"
        "  --intermediate              Compile an intermediate result intended for later merging.\n"
        "  --file-per-class            Produce a separate dex file per class.\n"
        "  --file-per-class-file       Produce a separate dex file per input class file.\n"
        "  --multi-dex                 Enable multi-dex output.\n"
        "  --no-desugaring             Force disable desugaring.\n"
        "  --desugar-dependencies      Include desugar dependencies.\n"
        "  --main-dex-list <file>      List of classes to place in the primary dex file.\n"
        "  --main-dex-list-output <f>  Output the computed main dex list.\n"
        "  --pg-map-output <file>      Output ProGuard-style name mapping file.\n"
        "  --pg-conf <file>            Add ProGuard configuration file.\n"
        "  --startup-profile <file>    Add startup profile.\n"
        "  --android-platform-build    Compile for Android platform build.\n"
        "  --force-jumbo-strings       Force jumbo string opcodes.\n"
        "  --obfuscate                 Obfuscate/randomize class, method, and field names.\n"
        "  --randomize-pkg             Randomize package names.\n"
        "  --repackage-classes <pkg>   Repackage all classes under randomized names in <pkg>.\n"
        "  --keep <class>              Keep specified internal class name un-obfuscated.\n"
        "  --seed <num>                Random seed for deterministic name randomization.\n"
        "  --version                   Print the version of d8.\n"
        "  --help                      Print this message.\n"
    );
}

int main(int argc, char **argv) {
    memset(&g_d8_opts, 0, sizeof(g_d8_opts));
    g_d8_opts.output_path = ".";
    g_d8_opts.min_api = 1;
    g_d8_opts.debug = true;

    if (argc <= 1) { print_usage(); return 0; }

    char **args = NULL;
    int nargs = 0;
    collect_args(argc - 1, argv + 1, &args, &nargs);

    const char *inputs[4096];
    int ninputs = 0;

    for (int i = 0; i < nargs; i++) {
        const char *a = args[i];
        if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) { print_usage(); return 0; }
        else if (strcmp(a, "--version") == 0) { printf("D8 8.7.14\n"); return 0; }
        else if (strcmp(a, "--release") == 0) { g_d8_opts.release = true; g_d8_opts.debug = false; }
        else if (strcmp(a, "--debug") == 0) { g_d8_opts.debug = true; g_d8_opts.release = false; }
        else if (strcmp(a, "--intermediate") == 0) { g_d8_opts.intermediate = true; }
        else if (strcmp(a, "--file-per-class") == 0 || strcmp(a, "--file-per-class-file") == 0) { g_d8_opts.file_per_class = true; }
        else if (strcmp(a, "--multi-dex") == 0) { g_d8_opts.multi_dex = true; }
        else if (strcmp(a, "--no-desugaring") == 0) { g_d8_opts.no_desugaring = true; }
        else if (strcmp(a, "--force-jumbo-strings") == 0) { g_d8_opts.force_jumbo_strings = true; }
        else if (strcmp(a, "--obfuscate") == 0 || strcmp(a, "--randomize") == 0) { g_d8_opts.obfuscate = true; }
        else if (strcmp(a, "--randomize-pkg") == 0) { g_d8_opts.randomize_pkg = true; }
        else if (strcmp(a, "--desugar-dependencies") == 0 || strcmp(a, "--android-platform-build") == 0) {}
        else if (strcmp(a, "--output") == 0) {
            if (i + 1 >= nargs) { fprintf(stderr, "Error: Missing argument for --output\n"); return 1; }
            g_d8_opts.output_path = args[++i];
        } else if (strcmp(a, "--min-api") == 0) {
            if (i + 1 >= nargs) { fprintf(stderr, "Error: Missing argument for --min-api\n"); return 1; }
            g_d8_opts.min_api = atoi(args[++i]);
        } else if (strcmp(a, "--pg-map-output") == 0) {
            if (i + 1 >= nargs) { fprintf(stderr, "Error: Missing argument for --pg-map-output\n"); return 1; }
            g_d8_opts.pg_map_output = args[++i];
        } else if (strcmp(a, "--repackage-classes") == 0) {
            if (i + 1 >= nargs) { fprintf(stderr, "Error: Missing argument for --repackage-classes\n"); return 1; }
            g_d8_opts.repackage_prefix = args[++i];
            for (char *p = g_d8_opts.repackage_prefix; *p; p++) if (*p == '.') *p = '/';
        } else if (strcmp(a, "--keep") == 0) {
            if (i + 1 >= nargs) { fprintf(stderr, "Error: Missing argument for --keep\n"); return 1; }
            if (g_d8_opts.nkeep < 256) {
                char *k = d8_strdup(args[++i]);
                for (char *p = k; *p; p++) if (*p == '.') *p = '/';
                g_d8_opts.keep_classes[g_d8_opts.nkeep++] = k;
            }
        } else if (strcmp(a, "--seed") == 0) {
            if (i + 1 >= nargs) { fprintf(stderr, "Error: Missing argument for --seed\n"); return 1; }
            g_d8_opts.rand_seed = (uint32_t)strtoul(args[++i], NULL, 10);
        } else if (strcmp(a, "--lib") == 0 || strcmp(a, "--classpath") == 0 ||
                   strcmp(a, "--main-dex-list") == 0 || strcmp(a, "--main-dex-list-output") == 0 ||
                   strcmp(a, "--pg-conf") == 0 || strcmp(a, "--startup-profile") == 0 ||
                   strcmp(a, "--map-diagnostics") == 0) {
            if (i + 1 >= nargs) { fprintf(stderr, "Error: Missing argument for %s\n", a); return 1; }
            i++;
        } else if (a[0] == '-') {
            fprintf(stderr, "Error: Unknown option: %s\n", a);
            return 1;
        } else {
            if (ninputs < 4096) inputs[ninputs++] = a;
        }
    }

    if (ninputs == 0) { fprintf(stderr, "Error: No input files specified\n"); return 1; }

    g_d8_opts.dex_version = dex_version_for_api(g_d8_opts.min_api);

    int cap = 32, nclasses = 0;
    JvmClass **classes = d8_malloc((size_t)cap * sizeof(JvmClass *));
    for (int i = 0; i < ninputs; i++) {
        if (!load_input_file(inputs[i], &classes, &nclasses, &cap)) return 1;
    }
    if (nclasses == 0) { fprintf(stderr, "Error: No class files found in inputs\n"); return 1; }

    obfuscate_classes(classes, nclasses);

    if (!write_dex_output(classes, nclasses)) return 1;
    return 0;
}
