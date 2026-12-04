#include "../../javac/src/javac.h"
#include <stdarg.h>
#include <sys/stat.h>
#include <zlib.h>

CompilerOpts g_opts;

void *xmalloc(size_t sz) { void *p = malloc(sz ? sz : 1); if (!p) exit(1); return p; }
void *xcalloc(size_t n, size_t sz) { void *p = calloc(n ? n : 1, sz ? sz : 1); if (!p) exit(1); return p; }
void *xrealloc(void *p, size_t sz) { void *q = realloc(p, sz ? sz : 1); if (!q) exit(1); return q; }
char *xstrdup(const char *s) { if (!s) return NULL; size_t l = strlen(s); char *p = xmalloc(l + 1); memcpy(p, s, l + 1); return p; }
char *xstrndup(const char *s, size_t n) { char *p = xmalloc(n + 1); memcpy(p, s, n); p[n] = '\0'; return p; }

void compile_error(const char *file, int line, const char *fmt, ...) {
    va_list ap;
    fprintf(stderr, "%s:%d: error: ", file ? file : "<unknown>", line);
    va_start(ap, fmt); vfprintf(stderr, fmt, ap); va_end(ap);
    fprintf(stderr, "\n");
    g_opts.error_count++;
}
void compile_warn(const char *file, int line, const char *fmt, ...) {
    if (g_opts.nowarn) return;
    va_list ap;
    fprintf(stderr, "%s:%d: warning: ", file ? file : "<unknown>", line);
    va_start(ap, fmt); vfprintf(stderr, fmt, ap); va_end(ap);
    fprintf(stderr, "\n");
    g_opts.warn_count++;
}

typedef struct { char *data; int len; int cap; } KStr;
static void ks_init(KStr *k) { k->cap = 4096; k->len = 0; k->data = xmalloc((size_t)k->cap); k->data[0] = '\0'; }
static void ks_addn(KStr *k, const char *s, int n) {
    if (n <= 0) return;
    if (k->len + n + 1 > k->cap) { while (k->len + n + 1 > k->cap) k->cap *= 2; k->data = xrealloc(k->data, (size_t)k->cap); }
    memcpy(k->data + k->len, s, (size_t)n);
    k->len += n;
    k->data[k->len] = '\0';
}
static void ks_add(KStr *k, const char *s) { ks_addn(k, s, (int)strlen(s)); }
static void ks_printf(KStr *k, const char *fmt, ...) {
    char buf[2048];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) ks_addn(k, buf, n);
}

static const char *map_kt_type(const char *t) {
    if (strcmp(t, "Int") == 0) return "int";
    if (strcmp(t, "Long") == 0) return "long";
    if (strcmp(t, "Double") == 0) return "double";
    if (strcmp(t, "Float") == 0) return "float";
    if (strcmp(t, "Boolean") == 0) return "boolean";
    if (strcmp(t, "Char") == 0) return "char";
    if (strcmp(t, "Byte") == 0) return "byte";
    if (strcmp(t, "Short") == 0) return "short";
    if (strcmp(t, "Unit") == 0) return "void";
    if (strcmp(t, "Any") == 0) return "Object";
    if (strcmp(t, "IntArray") == 0) return "int[]";
    if (strcmp(t, "LongArray") == 0) return "long[]";
    if (strcmp(t, "DoubleArray") == 0) return "double[]";
    if (strcmp(t, "BooleanArray") == 0) return "boolean[]";
    return t;
}

/* Convert Kotlin source into equivalent Java source for our JVM bytecode backend */
static char *transpile_kotlin_to_java(const char *kt_file, const char *src) {
    KStr hdr, body, top_members;
    ks_init(&hdr); ks_init(&body); ks_init(&top_members);

    const char *base = strrchr(kt_file, '/');
    base = base ? base + 1 : kt_file;
    const char *dot = strrchr(base, '.');
    char kt_cls[256];
    snprintf(kt_cls, sizeof(kt_cls), "%.*sKt", (int)(dot ? dot - base : (long)strlen(base)), base);

    const char *p = src;
    bool has_top_members = false;
    bool in_class = false;
    bool in_top_fun = false;
    int brace_depth = 0;

    while (*p) {
        while (*p && (*p == ' ' || *p == '\t' || *p == '\r')) p++;
        if (!*p) break;
        if (*p == '\n') { p++; continue; }
        if (p[0] == '/' && p[1] == '/') { while (*p && *p != '\n') p++; continue; }
        if (p[0] == '/' && p[1] == '*') {
            p += 2; while (*p && !(p[0] == '*' && p[1] == '/')) p++;
            if (*p) p += 2; continue;
        }

        if (strncmp(p, "package ", 8) == 0 && brace_depth == 0) {
            p += 8;
            const char *s = p;
            while (*p && *p != '\n' && *p != ';') p++;
            ks_printf(&hdr, "package %.*s;\n", (int)(p - s), s);
            if (*p == ';') p++;
            continue;
        }
        if (strncmp(p, "import ", 7) == 0 && brace_depth == 0) {
            p += 7;
            const char *s = p;
            while (*p && *p != '\n' && *p != ';') p++;
            ks_printf(&hdr, "import %.*s;\n", (int)(p - s), s);
            if (*p == ';') p++;
            continue;
        }

        /* Read one line/statement or block */
        KStr *dst = ((brace_depth == 0 && !in_class) || in_top_fun) ? &top_members : &body;

        if (strncmp(p, "class ", 6) == 0 || strncmp(p, "data class ", 11) == 0 ||
            strncmp(p, "open class ", 11) == 0 || strncmp(p, "public class ", 13) == 0) {
            bool is_data = strncmp(p, "data class ", 11) == 0;
            if (is_data) p += 11;
            else if (strncmp(p, "open class ", 11) == 0) p += 11;
            else if (strncmp(p, "public class ", 13) == 0) p += 13;
            else p += 6;
            while (*p == ' ') p++;
            const char *ns = p;
            while (*p && (isalnum((unsigned char)*p) || *p == '_')) p++;
            char cname[128]; snprintf(cname, sizeof(cname), "%.*s", (int)(p - ns), ns);
            while (*p == ' ') p++;

            if (is_data && *p == '(') {
                p++;
                ks_printf(&body, "public record %s(", cname);
                bool first = true;
                while (*p && *p != ')') {
                    while (*p == ' ' || *p == '\n') p++;
                    if (strncmp(p, "val ", 4) == 0 || strncmp(p, "var ", 4) == 0) p += 4;
                    while (*p == ' ') p++;
                    const char *vs = p; while (*p && (isalnum((unsigned char)*p) || *p == '_')) p++;
                    char vn[128]; snprintf(vn, sizeof(vn), "%.*s", (int)(p - vs), vs);
                    while (*p && *p != ':') p++; if (*p == ':') p++;
                    while (*p == ' ') p++;
                    const char *ts = p; while (*p && (isalnum((unsigned char)*p) || *p == '_' || *p == '<' || *p == '>')) p++;
                    char tn[128]; snprintf(tn, sizeof(tn), "%.*s", (int)(p - ts), ts);
                    if (!first) ks_add(&body, ", ");
                    ks_printf(&body, "%s %s", map_kt_type(tn), vn);
                    first = false;
                    while (*p == ' ' || *p == ',') p++;
                }
                if (*p == ')') p++;
                ks_add(&body, ") {}\n");
                continue;
            }

            ks_printf(&body, "public class %s ", cname);
            in_class = true;
            if (*p == '{') { ks_add(&body, "{\n"); p++; brace_depth++; }
            else ks_add(&body, "{}\n");
            continue;
        }

        if (strncmp(p, "fun ", 4) == 0) {
            p += 4; while (*p == ' ') p++;
            const char *fs = p; while (*p && (isalnum((unsigned char)*p) || *p == '_')) p++;
            char fname[128]; snprintf(fname, sizeof(fname), "%.*s", (int)(p - fs), fs);
            while (*p == ' ') p++;
            if (*p == '(') p++;
            KStr params; ks_init(&params);
            bool first = true;
            while (*p && *p != ')') {
                while (*p == ' ' || *p == '\n') p++;
                if (*p == ')') break;
                const char *ps = p; while (*p && (isalnum((unsigned char)*p) || *p == '_')) p++;
                char pn[128]; snprintf(pn, sizeof(pn), "%.*s", (int)(p - ps), ps);
                while (*p && *p != ':') p++; if (*p == ':') p++;
                while (*p == ' ') p++;
                const char *ts = p;
                if (strncmp(p, "Array<", 6) == 0) {
                    p += 6; const char *es = p; while (*p && *p != '>') p++;
                    char et[128]; snprintf(et, sizeof(et), "%.*s", (int)(p - es), es);
                    if (*p == '>') p++;
                    if (!first) ks_add(&params, ", ");
                    ks_printf(&params, "%s[] %s", map_kt_type(et), pn);
                } else {
                    while (*p && (isalnum((unsigned char)*p) || *p == '_')) p++;
                    char tn[128]; snprintf(tn, sizeof(tn), "%.*s", (int)(p - ts), ts);
                    if (!first) ks_add(&params, ", ");
                    ks_printf(&params, "%s %s", map_kt_type(tn), pn);
                }
                first = false;
                while (*p == ' ' || *p == ',') p++;
            }
            if (*p == ')') p++;
            while (*p == ' ') p++;
            char rtype[128] = "void";
            if (*p == ':') {
                p++; while (*p == ' ') p++;
                const char *rs = p; while (*p && (isalnum((unsigned char)*p) || *p == '_')) p++;
                char rt[128]; snprintf(rt, sizeof(rt), "%.*s", (int)(p - rs), rs);
                snprintf(rtype, sizeof(rtype), "%s", map_kt_type(rt));
            }
            while (*p == ' ') p++;

            if (dst == &top_members) has_top_members = true;
            const char *stat = (dst == &top_members) ? "static " : "";
            if (*p == '=') {
                p++; while (*p == ' ') p++;
                const char *es = p; while (*p && *p != '\n') p++;
                if (strcmp(rtype, "void") == 0) strcpy(rtype, "int");
                ks_printf(dst, "public %s%s %s(%s) { return %.*s; }\n",
                          stat, rtype, fname, params.data, (int)(p - es), es);
            } else {
                if (dst == &top_members) in_top_fun = true;
                if (strcmp(fname, "main") == 0 && params.len == 0) {
                    ks_printf(dst, "public static void main(String[] args) ");
                } else {
                    ks_printf(dst, "public %s%s %s(%s) ", stat, rtype, fname, params.data);
                }
            }
            free(params.data);
            continue;
        }

        if (strncmp(p, "val ", 4) == 0 || strncmp(p, "var ", 4) == 0) {
            bool is_val = (p[1] == 'a' && p[2] == 'l');
            p += 4; while (*p == ' ') p++;
            const char *vs = p; while (*p && (isalnum((unsigned char)*p) || *p == '_')) p++;
            char vn[128]; snprintf(vn, sizeof(vn), "%.*s", (int)(p - vs), vs);
            while (*p == ' ') p++;
            char vtype[128] = "var";
            if (*p == ':') {
                p++; while (*p == ' ') p++;
                const char *ts = p; while (*p && (isalnum((unsigned char)*p) || *p == '_')) p++;
                char tn[128]; snprintf(tn, sizeof(tn), "%.*s", (int)(p - ts), ts);
                snprintf(vtype, sizeof(vtype), "%s", map_kt_type(tn));
            }
            while (*p == ' ') p++;
            if (*p == '=') {
                p++; while (*p == ' ') p++;
                const char *es = p; while (*p && *p != '\n' && *p != ';') p++;
                if (dst == &top_members && !in_top_fun) {
                    has_top_members = true;
                    ks_printf(dst, "public static %s%s %s = %.*s;\n",
                              is_val ? "final " : "", strcmp(vtype, "var") == 0 ? "int" : vtype,
                              vn, (int)(p - es), es);
                } else {
                    ks_printf(dst, "%s%s %s = %.*s;\n",
                              is_val ? "final " : "", vtype, vn, (int)(p - es), es);
                }
                if (*p == ';') p++;
            }
            continue;
        }

        if (strncmp(p, "println(", 8) == 0) { ks_add(dst, "System.out.println("); p += 8; continue; }
        if (strncmp(p, "print(", 6) == 0) { ks_add(dst, "System.out.print("); p += 6; continue; }
        if (strncmp(p, "intArrayOf(", 11) == 0) {
            p += 11; const char *as = p; while (*p && *p != ')') p++;
            ks_printf(dst, "new int[]{%.*s}", (int)(p - as), as);
            if (*p == ')') p++;
            continue;
        }

        /* String template interpolation "$x" or "${expr}" */
        if (*p == '"') {
            p++;
            ks_add(dst, "\"");
            while (*p && *p != '"') {
                if (*p == '\\' && p[1]) { ks_addn(dst, p, 2); p += 2; continue; }
                if (*p == '$') {
                    p++;
                    if (*p == '{') {
                        p++;
                        const char *es = p; int d = 1;
                        while (*p && d > 0) { if (*p == '{') d++; else if (*p == '}') d--; if (d > 0) p++; }
                        ks_printf(dst, "\" + (%.*s) + \"", (int)(p - es), es);
                        if (*p == '}') p++;
                    } else {
                        const char *vs = p; while (*p && (isalnum((unsigned char)*p) || *p == '_')) p++;
                        ks_printf(dst, "\" + (%.*s) + \"", (int)(p - vs), vs);
                    }
                    continue;
                }
                ks_addn(dst, p, 1); p++;
            }
            if (*p == '"') p++;
            ks_add(dst, "\"");
            continue;
        }

        if (strncmp(p, "when ", 5) == 0 || strncmp(p, "when(", 5) == 0) {
            ks_add(dst, "switch "); p += 4; continue;
        }
        if (strncmp(p, "else ->", 7) == 0) {
            ks_add(dst, "default ->"); p += 7; continue;
        }

        if (*p == '{') { brace_depth++; ks_addn(dst, p++, 1); continue; }
        if (*p == '}') {
            if (brace_depth > 0) brace_depth--;
            if (brace_depth == 0) { in_class = false; in_top_fun = false; }
            ks_addn(dst, p++, 1);
            continue;
        }

        /* Statement line endings: append ';' where needed inside blocks */
        if (*p == '\n') { p++; continue; }
        const char *ls = p;
        while (*p && *p != '\n' && *p != '{' && *p != '}' && *p != '"' &&
               strncmp(p, "println(", 8) != 0 && strncmp(p, "print(", 6) != 0 &&
               strncmp(p, "intArrayOf(", 11) != 0 && strncmp(p, "else ->", 7) != 0) {
            p++;
        }
        ks_addn(dst, ls, (int)(p - ls));
        if (*p == '\n') {
            const char *chk = p - 1;
            while (chk > ls && (*chk == ' ' || *chk == '\t')) chk--;
            if (chk >= ls && *chk != '{' && *chk != '}' && *chk != ';' && *chk != ',' && *chk != ':') {
                ks_add(dst, ";");
            }
            ks_add(dst, "\n");
            p++;
        }
    }

    KStr final_java; ks_init(&final_java);
    ks_add(&final_java, hdr.data);
    if (has_top_members) {
        ks_printf(&final_java, "public class %s {\n%s}\n", kt_cls, top_members.data);
    }
    ks_add(&final_java, body.data);
    free(hdr.data); free(body.data); free(top_members.data);
    return final_java.data;
}

static char *read_file(const char *path) {
    FILE *f = fopen(path, "rb"); if (!f) return NULL;
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    char *b = xmalloc((size_t)sz + 1);
    size_t rd = fread(b, 1, (size_t)sz, f); b[rd] = '\0'; fclose(f);
    return b;
}

static void print_usage(void) {
    printf(
        "Usage: kotlinc <options> <source files>\n"
        "where possible options include:\n"
        "  -d <directory|jar>         Destination for generated class files\n"
        "  -classpath, -cp <path>     List of directories and JAR/ZIP archives\n"
        "  -jvm-target <version>      Target version of the generated JVM bytecode\n"
        "  -include-runtime           Include Kotlin runtime in the resulting JAR\n"
        "  -nowarn                    Generate no warnings\n"
        "  -verbose                   Enable verbose logging output\n"
        "  -version                   Display compiler version\n"
        "  -help, -h                  Print a synopsis of standard options\n"
    );
}

int main(int argc, char **argv) {
    memset(&g_opts, 0, sizeof(g_opts));
    g_opts.major_version = 49;
    g_opts.debug_info = true;

    if (argc <= 1) { print_usage(); return 0; }
    const char *files[1024]; int nfiles = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-version") == 0 || strcmp(a, "--version") == 0) {
            printf("info: kotlinc-jvm 2.1.0 (JRE 17.0.21)\n");
            return 0;
        } else if (strcmp(a, "-help") == 0 || strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
            print_usage(); return 0;
        } else if (strcmp(a, "-nowarn") == 0) g_opts.nowarn = true;
        else if (strcmp(a, "-verbose") == 0) g_opts.verbose = true;
        else if (strcmp(a, "-include-runtime") == 0) {}
        else if (strcmp(a, "-d") == 0 && i + 1 < argc) g_opts.out_dir = xstrdup(argv[++i]);
        else if ((strcmp(a, "-cp") == 0 || strcmp(a, "-classpath") == 0 ||
                  strcmp(a, "-jvm-target") == 0) && i + 1 < argc) i++;
        else if (a[0] == '-') { fprintf(stderr, "error: invalid flag: %s\n", a); return 1; }
        else if (nfiles < 1024) files[nfiles++] = a;
    }

    if (nfiles == 0) { fprintf(stderr, "error: no source files\n"); return 1; }
    if (g_opts.out_dir) mkdir(g_opts.out_dir, 0755);

    CompilationUnit **units = xcalloc((size_t)nfiles, sizeof(CompilationUnit *));
    for (int i = 0; i < nfiles; i++) {
        char *kt = read_file(files[i]);
        if (!kt) { fprintf(stderr, "error: file not found: %s\n", files[i]); return 1; }
        char *j_src = transpile_kotlin_to_java(files[i], kt);
        free(kt);
        int ntoks = 0;
        Token *toks = lex_file(files[i], j_src, &ntoks);
        units[i] = parse_unit(files[i], toks, ntoks);
        free(j_src);
    }

    if (g_opts.error_count == 0) {
        for (int i = 0; i < nfiles; i++) {
            if (units[i]) generate_unit(units[i], units, nfiles);
        }
    }
    return g_opts.error_count > 0 ? 1 : 0;
}
