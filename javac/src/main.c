#include "javac.h"
#include <stdarg.h>
#include <sys/stat.h>

CompilerOpts g_opts;

void *xmalloc(size_t sz) {
    void *p = malloc(sz ? sz : 1);
    if (!p) { fprintf(stderr, "javac: out of memory\n"); exit(1); }
    return p;
}

void *xcalloc(size_t n, size_t sz) {
    void *p = calloc(n ? n : 1, sz ? sz : 1);
    if (!p) { fprintf(stderr, "javac: out of memory\n"); exit(1); }
    return p;
}

void *xrealloc(void *p, size_t sz) {
    void *q = realloc(p, sz ? sz : 1);
    if (!q) { fprintf(stderr, "javac: out of memory\n"); exit(1); }
    return q;
}

char *xstrdup(const char *s) {
    if (!s) return NULL;
    size_t len = strlen(s);
    char *p = xmalloc(len + 1);
    memcpy(p, s, len + 1);
    return p;
}

char *xstrndup(const char *s, size_t n) {
    char *p = xmalloc(n + 1);
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

void compile_error(const char *file, int line, const char *fmt, ...) {
    va_list ap;
    fprintf(stderr, "%s:%d: error: ", file ? file : "<unknown>", line);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fprintf(stderr, "\n");
    g_opts.error_count++;
}

void compile_warn(const char *file, int line, const char *fmt, ...) {
    if (g_opts.nowarn) return;
    va_list ap;
    fprintf(stderr, "%s:%d: warning: ", file ? file : "<unknown>", line);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fprintf(stderr, "\n");
    g_opts.warn_count++;
}

static char *read_entire_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = xmalloc((size_t)sz + 1);
    size_t rd = fread(buf, 1, (size_t)sz, f);
    buf[rd] = '\0';
    fclose(f);
    return buf;
}

static void print_usage(void) {
    printf(
        "Usage: javac <options> <source files>\n"
        "where possible options include:\n"
        "  -g                         Generate all debugging info\n"
        "  -g:none                    Generate no debugging info\n"
        "  -nowarn                    Generate no warnings\n"
        "  -verbose                   Output messages about what the compiler is doing\n"
        "  -classpath <path>          Specify where to find user class files\n"
        "  -cp <path>                 Specify where to find user class files\n"
        "  --class-path <path>        Specify where to find user class files\n"
        "  -sourcepath <path>         Specify where to find input source files\n"
        "  -d <directory>             Specify where to place generated class files\n"
        "  -encoding <encoding>       Specify character encoding used by source files\n"
        "  -source <release>          Provide source compatibility with specified release\n"
        "  -target <release>          Generate class files for specific VM version\n"
        "  --release <release>        Compile for a specific VM version\n"
        "  -Werror                    Terminate compilation if warnings occur\n"
        "  -version                   Version information\n"
        "  --version                  Version information\n"
        "  -help, --help              Print a synopsis of standard options\n"
        "  @<filename>                Read options and filenames from file\n"
    );
}

static int parse_release_version(const char *s) {
    if (strcmp(s, "1.6") == 0 || strcmp(s, "6") == 0) return 49;
    if (strcmp(s, "1.7") == 0 || strcmp(s, "7") == 0) return 49;
    if (strcmp(s, "1.8") == 0 || strcmp(s, "8") == 0) return 49;
    if (strcmp(s, "11") == 0) return 49;
    if (strcmp(s, "17") == 0) return 49;
    return 49; /* Classfile v50 runs cleanly on Java 6..21+ without StackMapTable */
}

static void add_path_list(char **arr, int *count, const char *list) {
    char *copy = xstrdup(list);
    char *tok = strtok(copy, ":");
    while (tok && *count < MAX_PATHS) {
        arr[(*count)++] = xstrdup(tok);
        tok = strtok(NULL, ":");
    }
    free(copy);
}

static void collect_args(int argc, char **argv, char ***out_args, int *out_n) {
    int cap = 64, n = 0;
    char **res = xmalloc((size_t)cap * sizeof(char *));
    for (int i = 0; i < argc; i++) {
        if (argv[i][0] == '@' && argv[i][1] != '\0') {
            char *txt = read_entire_file(argv[i] + 1);
            if (!txt) {
                fprintf(stderr, "javac: file not found: %s\n", argv[i] + 1);
                exit(2);
            }
            char *p = txt;
            while (*p) {
                while (*p && isspace((unsigned char)*p)) p++;
                if (!*p) break;
                char *start = p;
                if (*p == '"' || *p == '\'') {
                    char q = *p++;
                    start = p;
                    while (*p && *p != q) p++;
                    if (*p) *p++ = '\0';
                } else {
                    while (*p && !isspace((unsigned char)*p)) p++;
                    if (*p) *p++ = '\0';
                }
                if (n + 1 >= cap) { cap *= 2; res = xrealloc(res, (size_t)cap * sizeof(char *)); }
                res[n++] = xstrdup(start);
            }
            free(txt);
        } else {
            if (n + 1 >= cap) { cap *= 2; res = xrealloc(res, (size_t)cap * sizeof(char *)); }
            res[n++] = xstrdup(argv[i]);
        }
    }
    *out_args = res;
    *out_n = n;
}

int main(int argc, char **argv) {
    memset(&g_opts, 0, sizeof(g_opts));
    g_opts.major_version = 49;
    g_opts.debug_info = true;

    if (argc <= 1) {
        print_usage();
        return 2;
    }

    char **args = NULL;
    int nargs = 0;
    collect_args(argc - 1, argv + 1, &args, &nargs);

    char *files[1024];
    int nfiles = 0;

    for (int i = 0; i < nargs; i++) {
        const char *a = args[i];
        if (strcmp(a, "-help") == 0 || strcmp(a, "--help") == 0 || strcmp(a, "-?") == 0) {
            print_usage();
            return 0;
        } else if (strcmp(a, "-version") == 0 || strcmp(a, "--version") == 0) {
            printf("javac 17.0.21\n");
            return 0;
        } else if (strcmp(a, "-fullversion") == 0) {
            printf("javac full version \"17.0.21\"\n");
            return 0;
        } else if (strcmp(a, "-g") == 0) {
            g_opts.debug_info = true;
        } else if (strcmp(a, "-g:none") == 0) {
            g_opts.debug_info = false;
        } else if (strcmp(a, "-nowarn") == 0) {
            g_opts.nowarn = true;
        } else if (strcmp(a, "-verbose") == 0) {
            g_opts.verbose = true;
        } else if (strcmp(a, "-Werror") == 0) {
            g_opts.werror = true;
        } else if (strcmp(a, "-d") == 0) {
            if (i + 1 >= nargs) { fprintf(stderr, "error: -d requires an argument\n"); return 2; }
            g_opts.out_dir = xstrdup(args[++i]);
        } else if (strcmp(a, "-cp") == 0 || strcmp(a, "-classpath") == 0 || strcmp(a, "--class-path") == 0) {
            if (i + 1 >= nargs) { fprintf(stderr, "error: %s requires an argument\n", a); return 2; }
            add_path_list(g_opts.classpath, &g_opts.nclasspath, args[++i]);
        } else if (strcmp(a, "-sourcepath") == 0 || strcmp(a, "--source-path") == 0) {
            if (i + 1 >= nargs) { fprintf(stderr, "error: %s requires an argument\n", a); return 2; }
            add_path_list(g_opts.sourcepath, &g_opts.nsourcepath, args[++i]);
        } else if (strcmp(a, "-encoding") == 0 || strcmp(a, "-source") == 0 ||
                   strcmp(a, "-target") == 0 || strcmp(a, "--release") == 0) {
            if (i + 1 >= nargs) { fprintf(stderr, "error: %s requires an argument\n", a); return 2; }
            const char *val = args[++i];
            if (strcmp(a, "-target") == 0 || strcmp(a, "--release") == 0) {
                g_opts.major_version = parse_release_version(val);
            }
        } else if (strncmp(a, "-X", 2) == 0 || strncmp(a, "-proc:", 6) == 0 ||
                   strcmp(a, "-deprecation") == 0 || strcmp(a, "-parameters") == 0) {
            /* accepted compatibility flags */
        } else if (a[0] == '-') {
            fprintf(stderr, "error: invalid flag: %s\n", a);
            return 2;
        } else {
            if (nfiles < 1024) files[nfiles++] = xstrdup(a);
        }
    }

    if (nfiles == 0) {
        fprintf(stderr, "error: no source files\n");
        return 2;
    }

    if (g_opts.out_dir) {
        mkdir(g_opts.out_dir, 0755);
    }

    CompilationUnit **units = xcalloc((size_t)nfiles, sizeof(CompilationUnit *));
    for (int i = 0; i < nfiles; i++) {
        if (g_opts.verbose) printf("[parsing started %s]\n", files[i]);
        char *src = read_entire_file(files[i]);
        if (!src) {
            fprintf(stderr, "error: file not found: %s\n", files[i]);
            g_opts.error_count++;
            continue;
        }
        int ntoks = 0;
        Token *toks = lex_file(files[i], src, &ntoks);
        units[i] = parse_unit(files[i], toks, ntoks);
        free(src);
    }

    if (g_opts.error_count == 0) {
        for (int i = 0; i < nfiles; i++) {
            if (units[i]) {
                generate_unit(units[i], units, nfiles);
            }
        }
    }

    if (g_opts.werror && g_opts.warn_count > 0 && g_opts.error_count == 0) {
        fprintf(stderr, "error: warnings found and -Werror specified\n");
        g_opts.error_count++;
    }

    if (g_opts.error_count > 0) {
        fprintf(stderr, "%d error%s\n", g_opts.error_count, g_opts.error_count == 1 ? "" : "s");
        return 1;
    }
    return 0;
}
