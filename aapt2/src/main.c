#include "aapt2.h"

void *a2_malloc(size_t sz) {
    void *p = malloc(sz ? sz : 1);
    if (!p) { fprintf(stderr, "aapt2: out of memory\n"); exit(1); }
    return p;
}
void *a2_calloc(size_t n, size_t sz) {
    void *p = calloc(n ? n : 1, sz ? sz : 1);
    if (!p) { fprintf(stderr, "aapt2: out of memory\n"); exit(1); }
    return p;
}
void *a2_realloc(void *p, size_t sz) {
    void *q = realloc(p, sz ? sz : 1);
    if (!q) { fprintf(stderr, "aapt2: out of memory\n"); exit(1); }
    return q;
}
char *a2_strdup(const char *s) {
    if (!s) return NULL;
    size_t l = strlen(s);
    char *p = a2_malloc(l + 1);
    memcpy(p, s, l + 1);
    return p;
}
char *a2_strndup(const char *s, size_t n) {
    char *p = a2_malloc(n + 1);
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

void abuf_init(ABuf *b) { b->cap = 512; b->len = 0; b->data = a2_malloc((size_t)b->cap); }
void abuf_u1(ABuf *b, uint8_t v) {
    if (b->len + 1 > b->cap) { b->cap *= 2; b->data = a2_realloc(b->data, (size_t)b->cap); }
    b->data[b->len++] = v;
}
void abuf_u2(ABuf *b, uint16_t v) { abuf_u1(b, (uint8_t)(v & 0xFF)); abuf_u1(b, (uint8_t)(v >> 8)); }
void abuf_u4(ABuf *b, uint32_t v) {
    abuf_u1(b, (uint8_t)(v & 0xFF)); abuf_u1(b, (uint8_t)((v >> 8) & 0xFF));
    abuf_u1(b, (uint8_t)((v >> 16) & 0xFF)); abuf_u1(b, (uint8_t)(v >> 24));
}
void abuf_bytes(ABuf *b, const void *p, int n) {
    if (n <= 0) return;
    if (b->len + n > b->cap) {
        while (b->len + n > b->cap) b->cap *= 2;
        b->data = a2_realloc(b->data, (size_t)b->cap);
    }
    memcpy(b->data + b->len, p, (size_t)n);
    b->len += n;
}
void abuf_align4(ABuf *b) { while (b->len & 3) abuf_u1(b, 0); }
void abuf_patch_u4(ABuf *b, int pos, uint32_t v) {
    b->data[pos] = (uint8_t)(v & 0xFF); b->data[pos + 1] = (uint8_t)((v >> 8) & 0xFF);
    b->data[pos + 2] = (uint8_t)((v >> 16) & 0xFF); b->data[pos + 3] = (uint8_t)(v >> 24);
}

static void expand_argfiles(int argc, char **argv, char ***out_args, int *out_n) {
    int cap = 64, n = 0;
    char **res = a2_malloc((size_t)cap * sizeof(char *));
    for (int i = 0; i < argc; i++) {
        if (argv[i][0] == '@' && argv[i][1] != '\0') {
            FILE *f = fopen(argv[i] + 1, "rb");
            if (!f) { fprintf(stderr, "aapt2 E: cannot open argfile %s\n", argv[i] + 1); exit(1); }
            fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
            char *txt = a2_malloc((size_t)sz + 1);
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
                if (n + 1 >= cap) { cap *= 2; res = a2_realloc(res, (size_t)cap * sizeof(char *)); }
                res[n++] = a2_strdup(start);
            }
            free(txt);
        } else {
            if (n + 1 >= cap) { cap *= 2; res = a2_realloc(res, (size_t)cap * sizeof(char *)); }
            res[n++] = a2_strdup(argv[i]);
        }
    }
    *out_args = res;
    *out_n = n;
}

static void print_help(void) {
    printf(
        "Android Asset Packaging Tool (aapt2) 2.19\n"
        "Usage: aapt2 [subcommand] [options] files...\n\n"
        "Subcommands:\n"
        "  compile   Compiles resources to be linked into an apk.\n"
        "  link      Links resources into an apk.\n"
        "  dump      Dumps information from an apk.\n"
        "  version   Prints the version of aapt2.\n"
        "  help      Prints this help message.\n"
    );
}

int main(int argc, char **argv) {
    if (argc < 2) { print_help(); return 0; }
    char **args = NULL; int nargs = 0;
    expand_argfiles(argc - 1, argv + 1, &args, &nargs);
    if (nargs < 1) { print_help(); return 0; }

    const char *sub = args[0];
    if (strcmp(sub, "version") == 0 || strcmp(sub, "--version") == 0) {
        printf("Android Asset Packaging Tool (aapt2) 2.19\n");
        return 0;
    }
    if (strcmp(sub, "help") == 0 || strcmp(sub, "--help") == 0 || strcmp(sub, "-h") == 0) {
        print_help();
        return 0;
    }
    if (strcmp(sub, "compile") == 0 || strcmp(sub, "c") == 0) return cmd_compile(nargs - 1, args + 1);
    if (strcmp(sub, "link") == 0 || strcmp(sub, "l") == 0) return cmd_link(nargs - 1, args + 1);
    if (strcmp(sub, "dump") == 0 || strcmp(sub, "d") == 0) return cmd_dump(nargs - 1, args + 1);
    fprintf(stderr, "aapt2 E: unknown command '%s'\n", sub);
    return 1;
}
