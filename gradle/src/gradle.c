#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <dirent.h>
#include <unistd.h>
#include <time.h>
#include <ctype.h>
#include <glob.h>
#include <zlib.h>

static bool g_info = false;
#define LOG_INFO(...) do { if (g_info) printf(__VA_ARGS__); } while (0)

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* Duration as "1H 23M 54S" / "23M 54S" / "54S" (whole seconds, no milliseconds). */
static const char *fmt_dur(double sec) {
    static char bufs[6][40];
    static int k = 0;
    char *b = bufs[k++ % 6];
    long t = sec < 0 ? 0 : (long)sec;
    long h = t / 3600, m = (t % 3600) / 60, s = t % 60;
    if (h > 0) snprintf(b, 40, "%ldH %ldM %ldS", h, m, s);
    else if (m > 0) snprintf(b, 40, "%ldM %ldS", m, s);
    else snprintf(b, 40, "%ldS", s);
    return b;
}

static long file_size(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    return (long)st.st_size;
}

static bool file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static bool dir_exists(const char *p) {
    struct stat st;
    return stat(p, &st) == 0 && S_ISDIR(st.st_mode);
}

static void mkdir_p(const char *path) {
    char tmp[1024]; snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') { *p = '\0'; mkdir(tmp, 0755); *p = '/'; }
    }
    mkdir(tmp, 0755);
}

static bool copy_file(const char *src, const char *dst) {
    FILE *fi = fopen(src, "rb");
    if (!fi) return false;
    FILE *fo = fopen(dst, "wb");
    if (!fo) { fclose(fi); return false; }
    uint8_t buf[16384];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), fi)) > 0) {
        if (fwrite(buf, 1, n, fo) != n) { fclose(fi); fclose(fo); return false; }
    }
    fclose(fi); fclose(fo);
    return true;
}

static void find_files_ext(const char *dir, const char *ext, char ***out, int *n, int *cap) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char full[1024]; snprintf(full, sizeof(full), "%s/%s", dir, de->d_name);
        struct stat st;
        if (stat(full, &st) == 0 && S_ISDIR(st.st_mode)) {
            find_files_ext(full, ext, out, n, cap);
        } else {
            size_t l = strlen(de->d_name), el = strlen(ext);
            if (!ext[0] || (l > el && strcmp(de->d_name + l - el, ext) == 0)) {
                if (*n >= *cap) { *cap = *cap ? *cap * 2 : 32; *out = realloc(*out, (size_t)(*cap) * sizeof(char *)); }
                (*out)[(*n)++] = strdup(full);
            }
        }
    }
    closedir(d);
}

static int run_cmd(char **argv, bool use_path) {
    if (g_info) {
        printf("  ");
        for (int i = 0; argv[i]; i++) printf(" %s", argv[i]);
        printf("\n");
        fflush(stdout);
    }

    pid_t pid = fork();
    if (pid == 0) {
        if (use_path) execvp(argv[0], argv);
        else execv(argv[0], argv);
        perror(argv[0]);
        _exit(127);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    int rc = WIFEXITED(status) ? WEXITSTATUS(status) : 1;
    if (rc != 0) {
        fprintf(stderr, "  Process '%s' exited with code %d\n", argv[0], rc);
    }
    return rc;
}

static uint16_t le16(const uint8_t *b) { return (uint16_t)(b[0] | (b[1] << 8)); }
static uint32_t le32(const uint8_t *b) {
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}
static void w16(uint8_t *b, uint16_t v) { b[0] = (uint8_t)(v & 0xFF); b[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *b, uint32_t v) {
    b[0] = (uint8_t)(v & 0xFF); b[1] = (uint8_t)((v >> 8) & 0xFF);
    b[2] = (uint8_t)((v >> 16) & 0xFF); b[3] = (uint8_t)(v >> 24);
}

/* Extract all classes*.dex from d8's classes.jar and append them to unaligned.apk */
static bool merge_dex_into_apk(const char *jar_path, const char *apk_path, uint32_t *out_dex_len, int *out_ndex) {
    FILE *fj = fopen(jar_path, "rb");
    if (!fj) return false;
    fseek(fj, 0, SEEK_END); long jsz = ftell(fj); fseek(fj, 0, SEEK_SET);
    uint8_t *jb = malloc((size_t)jsz);
    if (fread(jb, 1, (size_t)jsz, fj) != (size_t)jsz) { fclose(fj); free(jb); return false; }
    fclose(fj);

    typedef struct { char name[64]; uint8_t *data; uint32_t len; uint32_t crc; } DexItem;
    DexItem items[64];
    int nitems = 0;
    uint32_t total_dex_sz = 0;

    int jeocd = -1;
    for (int i = (int)jsz - 22; i >= 0 && i >= (int)jsz - 65557; i--) {
        if (jb[i] == 0x50 && jb[i+1] == 0x4B && jb[i+2] == 0x05 && jb[i+3] == 0x06) { jeocd = i; break; }
    }
    if (jeocd >= 0) {
        uint16_t nent = le16(jb + jeocd + 10);
        int pos = (int)le32(jb + jeocd + 16);
        for (uint16_t e = 0; e < nent && pos + 46 <= jsz && nitems < 64; e++) {
            uint16_t method = le16(jb + pos + 10);
            uint32_t csz = le32(jb + pos + 20);
            uint32_t usz = le32(jb + pos + 24);
            uint16_t fnl = le16(jb + pos + 28), exl = le16(jb + pos + 30), cml = le16(jb + pos + 32);
            uint32_t lfh = le32(jb + pos + 42);
            if (fnl < 64 && strncmp((const char *)(jb + pos + 46), "classes", 7) == 0 &&
                fnl > 10 && memcmp(jb + pos + 46 + fnl - 4, ".dex", 4) == 0) {
                uint32_t doff = lfh + 30 + le16(jb + lfh + 26) + le16(jb + lfh + 28);
                uint8_t *dex = malloc(usz);
                bool ok = false;
                if (method == 0) { memcpy(dex, jb + doff, usz); ok = true; }
                else if (method == 8) {
                    z_stream zs; memset(&zs, 0, sizeof(zs));
                    zs.next_in = jb + doff; zs.avail_in = csz;
                    zs.next_out = dex; zs.avail_out = usz;
                    if (inflateInit2(&zs, -MAX_WBITS) == Z_OK) {
                        int rc = inflate(&zs, Z_FINISH);
                        inflateEnd(&zs);
                        ok = (rc == Z_STREAM_END || rc == Z_OK);
                    }
                }
                if (ok) {
                    memcpy(items[nitems].name, jb + pos + 46, fnl);
                    items[nitems].name[fnl] = '\0';
                    items[nitems].data = dex;
                    items[nitems].len = usz;
                    items[nitems].crc = le32(jb + pos + 16);
                    total_dex_sz += usz;
                    nitems++;
                } else {
                    free(dex);
                }
            }
            pos += 46 + fnl + exl + cml;
        }
    }
    free(jb);
    if (nitems == 0) return false;
    if (out_dex_len) *out_dex_len = total_dex_sz;
    if (out_ndex) *out_ndex = nitems;

    FILE *fa = fopen(apk_path, "rb");
    if (!fa) { for (int i = 0; i < nitems; i++) free(items[i].data); return false; }
    fseek(fa, 0, SEEK_END); long asz = ftell(fa); fseek(fa, 0, SEEK_SET);
    uint8_t *ab = malloc((size_t)asz);
    if (fread(ab, 1, (size_t)asz, fa) != (size_t)asz) { fclose(fa); free(ab); for (int i = 0; i < nitems; i++) free(items[i].data); return false; }
    fclose(fa);

    int aeocd = -1;
    for (int i = (int)asz - 22; i >= 0 && i >= (int)asz - 65557; i--) {
        if (ab[i] == 0x50 && ab[i+1] == 0x4B && ab[i+2] == 0x05 && ab[i+3] == 0x06) { aeocd = i; break; }
    }
    if (aeocd < 0) { free(ab); for (int i = 0; i < nitems; i++) free(items[i].data); return false; }

    uint16_t anent = le16(ab + aeocd + 10);
    uint32_t acd_off = le32(ab + aeocd + 16);
    uint32_t acd_sz = le32(ab + aeocd + 12);

    FILE *fo = fopen(apk_path, "wb");
    if (!fo) { free(ab); for (int i = 0; i < nitems; i++) free(items[i].data); return false; }
    fwrite(ab, 1, acd_off, fo);

    uint32_t lfh_offs[64];
    uint32_t cur_off = acd_off;
    for (int i = 0; i < nitems; i++) {
        lfh_offs[i] = cur_off;
        uint16_t fnl = (uint16_t)strlen(items[i].name);
        uint8_t lfh[30] = {0};
        w32(lfh, 0x04034B50); w16(lfh + 4, 20); w32(lfh + 14, items[i].crc);
        w32(lfh + 18, items[i].len); w32(lfh + 22, items[i].len); w16(lfh + 26, fnl);
        fwrite(lfh, 1, 30, fo);
        fwrite(items[i].name, 1, fnl, fo);
        fwrite(items[i].data, 1, items[i].len, fo);
        cur_off += 30 + fnl + items[i].len;
    }

    uint32_t new_cd_off = cur_off;
    fwrite(ab + acd_off, 1, acd_sz, fo);

    uint32_t extra_cd_sz = 0;
    for (int i = 0; i < nitems; i++) {
        uint16_t fnl = (uint16_t)strlen(items[i].name);
        uint8_t cd[46] = {0};
        w32(cd, 0x02014B50); w16(cd + 4, 20); w16(cd + 6, 20);
        w32(cd + 16, items[i].crc); w32(cd + 20, items[i].len); w32(cd + 24, items[i].len);
        w16(cd + 28, fnl); w32(cd + 42, lfh_offs[i]);
        fwrite(cd, 1, 46, fo);
        fwrite(items[i].name, 1, fnl, fo);
        extra_cd_sz += 46 + fnl;
        free(items[i].data);
    }

    uint8_t eocd[22]; memcpy(eocd, ab + aeocd, 22);
    w16(eocd + 8, (uint16_t)(anent + nitems));
    w16(eocd + 10, (uint16_t)(anent + nitems));
    w32(eocd + 12, acd_sz + extra_cd_sz);
    w32(eocd + 16, new_cd_off);
    fwrite(eocd, 1, 22, fo);

    fclose(fo); free(ab);
    return true;
}
static int android_api_of(const char *path) {
    const char *p = strstr(path, "android-");
    return p ? atoi(p + 8) : 0;
}

/* Locate android.jar: $ANDROID_JAR, then $ANDROID_HOME / $ANDROID_SDK_ROOT / ~/android-sdk platforms/android-N (highest N). */
static bool find_android_jar(const char *home, char *out, size_t out_sz) {
    const char *env = getenv("ANDROID_JAR");
    if (env && env[0] && file_exists(env)) { snprintf(out, out_sz, "%s", env); return true; }
    /* $HOME/platforms/android-<N>/android.jar is checked first, then the usual SDK roots */
    const char *roots[5] = { home ? home : ".", getenv("ANDROID_HOME"), getenv("ANDROID_SDK_ROOT"), NULL, NULL };
    char hroot[1280];
    snprintf(hroot, sizeof(hroot), "%s/android-sdk", home ? home : ".");
    roots[3] = hroot;
    int best = -1; char best_path[1280] = "";
    for (int r = 0; r < 4; r++) {
        if (!roots[r] || !roots[r][0]) continue;
        char pattern[1400];
        snprintf(pattern, sizeof(pattern), "%s/platforms/android-*/android.jar", roots[r]);
        glob_t g;
        if (glob(pattern, 0, NULL, &g) == 0) {
            for (size_t i = 0; i < g.gl_pathc; i++) {
                int api = android_api_of(g.gl_pathv[i]);
                if (api > best) { best = api; snprintf(best_path, sizeof(best_path), "%s", g.gl_pathv[i]); }
            }
        }
        globfree(&g);
        if (best >= 0) break;
    }
    if (best < 0) return false;
    snprintf(out, out_sz, "%s", best_path);
    return true;
}

static bool find_apksigner_jar(const char *tools_dir, const char *home, char *out_jar, size_t out_sz) {
    const char *env_jar = getenv("ANDROID_APKSIGNER_JAR");
    if (env_jar && env_jar[0] && file_exists(env_jar)) {
        snprintf(out_jar, out_sz, "%s", env_jar);
        return true;
    }
    const char *prefix = getenv("PREFIX");
    char b0[1280], b1[1280], b2[1280], b3[1280], b4[1280];
    snprintf(b0, sizeof(b0), "%s/apksigner.jar", tools_dir);
    snprintf(b1, sizeof(b1), "%s/../apksigner.jar", tools_dir);
    snprintf(b2, sizeof(b2), "%s/lib/apksigner.jar", tools_dir);
    snprintf(b3, sizeof(b3), "%s/share/java/apksigner.jar", prefix ? prefix : "/data/data/com.termux/files/usr");
    snprintf(b4, sizeof(b4), "%s/android-sdk/tools/apksigner.jar", home ? home : ".");
    const char *candidates[] = { b0, b1, b2, b3, b4, "/usr/share/java/apksigner.jar", NULL };
    for (int i = 0; candidates[i]; i++) {
        if (file_exists(candidates[i])) {
            snprintf(out_jar, out_sz, "%s", candidates[i]);
            return true;
        }
    }
    char pattern[1280];
    snprintf(pattern, sizeof(pattern), "%s/android-sdk/build-tools/*/lib/apksigner.jar", home ? home : ".");
    glob_t g;
    if (glob(pattern, 0, NULL, &g) == 0 && g.gl_pathc > 0) {
        snprintf(out_jar, out_sz, "%s", g.gl_pathv[g.gl_pathc - 1]);
        globfree(&g);
        return true;
    }
    globfree(&g);
    return false;
}

static void resolve_keystore(const char *cli_ks, const char *tools_dir, const char *home,
                             char *out_ks, size_t out_sz) {
    if (cli_ks && cli_ks[0] && file_exists(cli_ks)) {
        snprintf(out_ks, out_sz, "%s", cli_ks);
        return;
    }
    char k_tools_parent[1536], k_tools_latest[1536], k_android[1536];
    snprintf(k_tools_parent, sizeof(k_tools_parent), "%s/../keystore.jks", tools_dir);
    snprintf(k_tools_latest, sizeof(k_tools_latest), "%s/keystore.jks", tools_dir);
    snprintf(k_android, sizeof(k_android), "%s/.android/debug.keystore", home ? home : ".");

    const char *cands[] = {
        "keystore.jks", "app/keystore.jks", k_tools_parent, k_tools_latest, k_android, NULL
    };
    for (int i = 0; cands[i]; i++) {
        if (file_exists(cands[i])) {
            snprintf(out_ks, out_sz, "%s", cands[i]);
            return;
        }
    }
    /* Default location: .../tools/keystore.jks */
    snprintf(out_ks, out_sz, "%s", k_tools_parent);
}

#include "deps.c"

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    double t_start = now_sec();
    const char *task = "assembleRelease";
    const char *cli_ks = NULL;
    const char *cli_ks_pass = "pass:android";
    const char *cli_ks_alias = "androiddebugkey";
    const char *cli_key_pass = "pass:android";

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--ks") == 0 && i + 1 < argc) cli_ks = argv[++i];
        else if (strcmp(argv[i], "--ks-pass") == 0 && i + 1 < argc) cli_ks_pass = argv[++i];
        else if (strcmp(argv[i], "--ks-key-alias") == 0 && i + 1 < argc) cli_ks_alias = argv[++i];
        else if (strcmp(argv[i], "--key-pass") == 0 && i + 1 < argc) cli_key_pass = argv[++i];
        else if (strcmp(argv[i], "--offline") == 0) g_offline = true;
        else if (strcmp(argv[i], "--refresh-dependencies") == 0) g_refresh = true;
        else if (strcmp(argv[i], "--info") == 0 || strcmp(argv[i], "-i") == 0) g_info = true;
        else if (argv[i][0] != '-') task = argv[i];
        else if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-v") == 0) {
            printf("Gradle 8.10\n"); return 0;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: gradle [assembleRelease|assembleDebug|build|installRelease|dependencies|tasks|clean|--version]\n"
                   "              [--offline] [--refresh-dependencies]\n"
                   "              [--ks <keystore.jks> --ks-pass pass:... --ks-key-alias ... --key-pass pass:...]\n"
                   "Env: ANDROID_JAR, ANDROID_TOOLS_DIR, M2_REPO (default ~/.m2/repository), GRADLE_REPOS (';' separated)\n");
            return 0;
        }
    }

    const char *variant = (strstr(task, "Debug") || strstr(task, "debug")) ? "debug" : "release";
    const char *Variant = strcmp(variant, "debug") == 0 ? "Debug" : "Release";
    char out_apk[64];
    snprintf(out_apk, sizeof(out_apk), "build/app-%s.apk", variant);

    if (strcmp(task, "tasks") == 0) {
        printf("Build tasks\n-----------\n"
               "assembleRelease / assembleDebug / build - Build and sign the APK\n"
               "installRelease / installDebug           - Build, then 'adb install -r'\n"
               "clean                                   - Delete build output\n\n"
               "Help tasks\n----------\n"
               "dependencies                            - Print the resolved dependency tree\n"
               "tasks                                   - This list\n");
        return 0;
    }

    if (strcmp(task, "clean") == 0) {
        printf("> Task :clean\n");
        if (system("rm -rf build app/build") != 0) return 1;
        printf("\nBUILD SUCCESSFUL IN %s\n", fmt_dur(now_sec() - t_start));
        return 0;
    }

    const char *env_dir = getenv("ANDROID_TOOLS_DIR");
    const char *home = getenv("HOME");
    char tools_dir[1024];
    if (env_dir && env_dir[0]) snprintf(tools_dir, sizeof(tools_dir), "%s", env_dir);
    else snprintf(tools_dir, sizeof(tools_dir), "%s/android-sdk/tools/latest", home ? home : ".");

    char cwd[1024];
    if (!getcwd(cwd, sizeof(cwd))) snprintf(cwd, sizeof(cwd), ".");

    /* Auto-detect project layout: app/src/main/... vs src/main/... vs flat */
    const char *manifest_path = "AndroidManifest.xml";
    const char *res_dir = "res";
    const char *java_dir = "src";
    const char *kotlin_dir = NULL;
    const char *assets_dir = NULL;
    bool is_app_module = false;

    if (file_exists("app/src/main/AndroidManifest.xml")) {
        is_app_module = true;
        manifest_path = "app/src/main/AndroidManifest.xml";
        if (dir_exists("app/src/main/res")) res_dir = "app/src/main/res";
        if (dir_exists("app/src/main/java")) java_dir = "app/src/main/java";
        if (dir_exists("app/src/main/kotlin")) kotlin_dir = "app/src/main/kotlin";
        if (dir_exists("app/src/main/assets")) assets_dir = "app/src/main/assets";
    } else if (file_exists("src/main/AndroidManifest.xml")) {
        manifest_path = "src/main/AndroidManifest.xml";
        if (dir_exists("src/main/res")) res_dir = "src/main/res";
        if (dir_exists("src/main/java")) java_dir = "src/main/java";
        if (dir_exists("src/main/kotlin")) kotlin_dir = "src/main/kotlin";
        if (dir_exists("src/main/assets")) assets_dir = "src/main/assets";
    } else {
        if (dir_exists("assets")) assets_dir = "assets";
    }

    char aapt2[1280], javac[1280], kotlinc[1280], d8[1280], zipaligner[1280], apksigner_bin[1280];
    snprintf(aapt2, sizeof(aapt2), "%s/aapt2", tools_dir);
    snprintf(javac, sizeof(javac), "%s/javac", tools_dir);
    snprintf(kotlinc, sizeof(kotlinc), "%s/kotlinc", tools_dir);
    snprintf(d8, sizeof(d8), "%s/d8", tools_dir);
    snprintf(zipaligner, sizeof(zipaligner), "%s/zipaligner", tools_dir);
    snprintf(apksigner_bin, sizeof(apksigner_bin), "%s/apksigner", tools_dir);

    const char *module_dir = is_app_module ? "app" : ".";
    Cfg *cfg = calloc(1, sizeof(Cfg));
    init_default_repos();
    {
        const char *scripts[] = { "settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts",
                                  "app/build.gradle", "app/build.gradle.kts", NULL };
        for (int i = 0; scripts[i]; i++) {
            if (!is_app_module && strncmp(scripts[i], "app/", 4) == 0) continue;
            if (file_exists(scripts[i]) && parse_build_gradle(cfg, scripts[i])) LOG_INFO("  Read %s\n", scripts[i]);
        }
    }
    const char *min_sdk = cfg->min_sdk[0] ? cfg->min_sdk : "24";
    const char *target_sdk = cfg->target_sdk[0] ? cfg->target_sdk : "35";

    if (strcmp(task, "dependencies") == 0) {
        printf("> Task :dependencies\n\nreleaseRuntimeClasspath - Runtime classpath of compilation 'release'.\n");
        g_cfg_ptr = cfg;
        deps_add_direct(cfg);
        for (int i = 0; i < cfg->nmodules; i++) module_discover(cfg->modules[i]);
        for (int i = 0; i < g_nmod; i++) printf("  +--- project :%s\n", g_mod[i].dir);
        if (g_ndep == 0) printf("  No dependencies\n"); else print_tree();
        printf("\nBUILD %s IN %s\n", g_dep_failed ? "FAILED" : "SUCCESSFUL", fmt_dur(now_sec() - t_start));
        return g_dep_failed ? 1 : 0;
    }

    LOG_INFO("Starting a Gradle Daemon (native runner, 1 worker)\n");
    printf("> Configure project %s\n", is_app_module ? ":app" : ":");
    LOG_INFO("  Project directory : %s\n", cwd);
    LOG_INFO("  Toolchain dir     : %s\n", tools_dir);
    LOG_INFO("  Requested task    : %s\n", task);
    LOG_INFO("  Manifest          : %s\n", manifest_path);
    LOG_INFO("  Resources         : %s\n", res_dir);
    LOG_INFO("  Java sources      : %s\n", java_dir);
    if (kotlin_dir) LOG_INFO("  Kotlin sources    : %s\n", kotlin_dir);
    if (assets_dir) LOG_INFO("  Assets            : %s\n", assets_dir);
    LOG_INFO("  compileSdk / minSdk / targetSdk : %s / %s / %s\n", cfg->compile_sdk[0] ? cfg->compile_sdk : "35", min_sdk, target_sdk);

    double t0 = now_sec();
    printf("> Task :preBuild UP-TO-DATE\n");
    /* generated sources and classes are rebuilt every run: stale R.java / .class files from an
     * earlier build (or an older toolchain) must never reach javac or d8. build/deps stays cached. */
    if (system("rm -rf build/gen build/classes build/classes.jar build/unaligned.apk build/aligned.apk build/compiled.zip") != 0) return 1;
    mkdir_p("build/gen");
    mkdir_p("build/classes");
    LOG_INFO("  :preBuild finished in %s\n", fmt_dur(now_sec() - t0));

    /* 0. dependency resolution: Maven + libs/ (+ AAR extraction, native libs) */
    t0 = now_sec();
    printf("> Task :resolve%sDependencies\n", Variant);
    mkdir_p("build/deps");
    resolve_all(cfg, module_dir, aapt2);
    if (g_dep_failed) { fprintf(stderr, "FAILURE: Could not resolve all dependencies (see messages above).\n"); return 1; }
    LOG_INFO("  %d dependency(ies); classpath jars: %d, dex jars: %d, library resource sets: %d, native libs: %d\n",
             g_ndep, g_ncp, g_ndex, g_nresz, g_nnat);
    LOG_INFO("  :resolve%sDependencies finished in %s\n", Variant, fmt_dur(now_sec() - t0));

    /* 1. aapt2 compile & link */
    char **res_files = NULL; int nres = 0, rcap = 0;
    find_files_ext(res_dir, "", &res_files, &nres, &rcap);
    t0 = now_sec();
    printf("> Task :compile%sResources\n", Variant);
    LOG_INFO("  Found %d resource file(s) in %s/\n", nres, res_dir);
    char *c_args[] = { aapt2, "compile", "--dir", (char *)res_dir, "-o", "build/compiled.zip", NULL };
    if (run_cmd(c_args, false) != 0) { fprintf(stderr, "FAILURE: Task :compileReleaseResources failed.\n"); return 1; }
    LOG_INFO("  Output build/compiled.zip (%ld bytes) in %s\n",
             file_size("build/compiled.zip"), fmt_dur(now_sec() - t0));

    t0 = now_sec();
    printf("> Task :process%sResources\n", Variant);
    LOG_INFO("  Linking %s + %d resource(s)%s%s\n",
             manifest_path, nres, assets_dir ? " + " : "", assets_dir ? assets_dir : "");
    char app_pkg[200] = "", manifest_pkg[200] = "", r_pkg[200] = "";
    const char *link_manifest = manifest_path;
    manifest_package(manifest_path, manifest_pkg, sizeof(manifest_pkg));
    snprintf(r_pkg, sizeof(r_pkg), "%s", cfg->ns[0] ? cfg->ns : (manifest_pkg[0] ? manifest_pkg : cfg->app_id));
    if (!r_pkg[0]) { fprintf(stderr, "FAILURE: no package: set 'namespace' in build.gradle or package= in the manifest.\n"); return 1; }
    snprintf(app_pkg, sizeof(app_pkg), "%s", cfg->app_id[0] ? cfg->app_id : r_pkg);
    LOG_INFO("  namespace %s, applicationId %s, variant %s\n", r_pkg, app_pkg, variant);
    if (g_nlibman > 0) {
        if (merge_manifests(manifest_path, "build/merged/AndroidManifest.xml", app_pkg, sizeof(app_pkg))) {
            link_manifest = "build/merged/AndroidManifest.xml";
            LOG_INFO("  Merged %d library manifest(s) -> %s\n", g_nlibman, link_manifest);
        }
    }
    if (g_nassets > 0) {
        if (system("rm -rf build/merged_assets && mkdir -p build/merged_assets") != 0) return 1;
        for (int i = 0; i < g_nassets; i++) {
            char cmd[2400]; snprintf(cmd, sizeof(cmd), "cp -r '%s'/. build/merged_assets/", g_asset_dirs[i]);
            if (system(cmd) != 0) return 1;
        }
        if (assets_dir) {
            char cmd[2400]; snprintf(cmd, sizeof(cmd), "cp -r '%s'/. build/merged_assets/", assets_dir);
            if (system(cmd) != 0) return 1;
        }
        assets_dir = "build/merged_assets";
    }
    {
        char *l_args[700]; int nl = 0;
        l_args[nl++] = aapt2; l_args[nl++] = "link"; l_args[nl++] = "--manifest"; l_args[nl++] = (char *)link_manifest;
        l_args[nl++] = "-o"; l_args[nl++] = "build/unaligned.apk"; l_args[nl++] = "--java"; l_args[nl++] = "build/gen";
        l_args[nl++] = "--min-sdk-version"; l_args[nl++] = (char *)min_sdk;
        l_args[nl++] = "--target-sdk-version"; l_args[nl++] = (char *)target_sdk;
        if (strcmp(r_pkg, manifest_pkg) != 0) { l_args[nl++] = "--custom-package"; l_args[nl++] = r_pkg; }
        if (cfg->version_code[0]) { l_args[nl++] = "--version-code"; l_args[nl++] = cfg->version_code; }
        if (cfg->version_name[0]) { l_args[nl++] = "--version-name"; l_args[nl++] = cfg->version_name; }
        if (assets_dir) { l_args[nl++] = "-A"; l_args[nl++] = (char *)assets_dir; }
        for (int i = 0; i < g_nresz && nl < 690; i++) l_args[nl++] = g_res_zips[i];
        l_args[nl++] = "build/compiled.zip";
        l_args[nl] = NULL;
        if (run_cmd(l_args, false) != 0) { fprintf(stderr, "FAILURE: Task :processReleaseResources failed.\n"); return 1; }
    }
    generate_lib_r(r_pkg);
    gen_buildconfig(r_pkg, app_pkg, variant, cfg->version_code, cfg->version_name);
    LOG_INFO("  Generated build/unaligned.apk (%ld bytes) + R.java in %s\n",
             file_size("build/unaligned.apk"), fmt_dur(now_sec() - t0));

    /* 2. kotlinc (if any .kt files in java_dir or kotlin_dir) */
    char **kt_files = NULL; int nkt = 0, kcap = 0;
    find_files_ext(java_dir, ".kt", &kt_files, &nkt, &kcap);
    if (kotlin_dir) find_files_ext(kotlin_dir, ".kt", &kt_files, &nkt, &kcap);
    if (nkt > 0) {
        t0 = now_sec();
        printf("> Task :compile%sKotlin\n", Variant);
        LOG_INFO("  Compiling %d Kotlin source file(s)\n", nkt);
        char **k_args = malloc((size_t)(nkt + 4) * sizeof(char *));
        k_args[0] = kotlinc; k_args[1] = "-d"; k_args[2] = "build/classes";
        for (int i = 0; i < nkt; i++) k_args[3 + i] = kt_files[i];
        k_args[3 + nkt] = NULL;
        if (run_cmd(k_args, false) != 0) { fprintf(stderr, "FAILURE: Task :compileReleaseKotlin failed.\n"); return 1; }
        free(k_args);
        LOG_INFO("  Completed in %s\n", fmt_dur(now_sec() - t0));
    } else {
        printf("> Task :compile%sKotlin NO-SOURCE\n", Variant);
    }

    /* 3. javac (.java in java_dir and build/gen/) */
    t0 = now_sec();
    printf("> Task :compile%sJavaWithJavac\n", Variant);
    char **java_files = NULL; int nj = 0, jcap = 0;
    find_files_ext(java_dir, ".java", &java_files, &nj, &jcap);
    find_files_ext("build/gen", ".java", &java_files, &nj, &jcap);
    for (int i = 0; i < g_nmod; i++) find_files_ext(g_mod[i].java, ".java", &java_files, &nj, &jcap);
    LOG_INFO("  Compiling %d Java source file(s) -> build/classes/\n", nj);
    if (nj > 0) {
        char android_jar[1280];
        if (!find_android_jar(home, android_jar, sizeof(android_jar))) {
            fprintf(stderr, "FAILURE: android.jar not found. Set ANDROID_JAR, or install a platform at "
                            "$HOME/platforms/android-N/android.jar (e.g. android-35).\n");
            return 1;
        }
        LOG_INFO("  Using android.jar: %s\n", android_jar);
        size_t cp_cap = strlen(android_jar) + 64;
        for (int i = 0; i < g_ncp; i++) cp_cap += strlen(g_cp_jars[i]) + 2;
        char *cp_arg = malloc(cp_cap);
        snprintf(cp_arg, cp_cap, "build/classes:%s", android_jar);
        for (int i = 0; i < g_ncp; i++) { strcat(cp_arg, ":"); strcat(cp_arg, g_cp_jars[i]); }
        char **j_args = malloc((size_t)(nj + 6) * sizeof(char *));
        j_args[0] = javac; j_args[1] = "-cp"; j_args[2] = cp_arg;
        j_args[3] = "-d"; j_args[4] = "build/classes";
        for (int i = 0; i < nj; i++) j_args[5 + i] = java_files[i];
        j_args[5 + nj] = NULL;
        if (run_cmd(j_args, false) != 0) { fprintf(stderr, "FAILURE: Task :compileReleaseJavaWithJavac failed.\n"); return 1; }
        free(j_args);
    }
    char **cls_files = NULL; int ncls = 0, ccap = 0;
    find_files_ext("build/classes", ".class", &cls_files, &ncls, &ccap);
    LOG_INFO("  Emitted %d .class file(s) in %s\n", ncls, fmt_dur(now_sec() - t0));

    /* 4. d8 -> classes.jar -> merge classes.dex into unaligned.apk */
    t0 = now_sec();
    printf("> Task :dexBuilder%s\n", Variant);
    LOG_INFO("  Translating %d .class file(s) + %d library jar(s) to Dalvik bytecode (minApi=%s)\n", ncls, g_ndex, min_sdk);
    char *d_args[MAXJARS + 12]; int nd = 0;
    d_args[nd++] = d8; d_args[nd++] = strcmp(variant, "debug") == 0 ? "--debug" : "--release"; d_args[nd++] = "--min-api"; d_args[nd++] = (char *)min_sdk;
    if (g_ndex > 0 || ncls > 500) d_args[nd++] = "--multi-dex";
    d_args[nd++] = "--output"; d_args[nd++] = "build/classes.jar"; d_args[nd++] = "build/classes";
    for (int i = 0; i < g_ndex && nd < MAXJARS + 10; i++) d_args[nd++] = g_dex_jars[i];
    d_args[nd] = NULL;
    if (run_cmd(d_args, false) != 0) { fprintf(stderr, "FAILURE: Task :dexBuilderRelease failed.\n"); return 1; }
    LOG_INFO("  Built build/classes.jar (%ld bytes) in %s\n",
             file_size("build/classes.jar"), fmt_dur(now_sec() - t0));

    t0 = now_sec();
    printf("> Task :mergeDex%s\n", Variant);
    uint32_t dex_sz = 0; int ndex_files = 0;
    if (!merge_dex_into_apk("build/classes.jar", "build/unaligned.apk", &dex_sz, &ndex_files)) {
        fprintf(stderr, "FAILURE: Task :mergeDexRelease failed.\n");
        return 1;
    }
    LOG_INFO("  Merged %d dex file(s) (%u bytes) into build/unaligned.apk (%ld bytes) in %s\n",
             ndex_files, dex_sz, file_size("build/unaligned.apk"), fmt_dur(now_sec() - t0));

    /* native libraries -> lib/<abi>/*.so (stored, so zipalign can page-align them) */
    if (g_nnat > 0) {
        ApkEntry *ents = calloc((size_t)g_nnat, sizeof(ApkEntry));
        int ne = 0;
        for (int i = 0; i < g_nnat; i++) {
            long sz = 0;
            uint8_t *data = (uint8_t *)slurp(g_nat[i].src, &sz);
            if (!data) { fprintf(stderr, "  Cannot read %s\n", g_nat[i].src); continue; }
            snprintf(ents[ne].name, sizeof(ents[ne].name), "lib/%s/%s", g_nat[i].abi, g_nat[i].name);
            ents[ne].data = data; ents[ne].len = (uint32_t)sz;
            LOG_INFO("  lib/%s/%s (%ld bytes)\n", g_nat[i].abi, g_nat[i].name, sz);
            ne++;
        }
        if (!apk_add_entries("build/unaligned.apk", ents, ne)) { fprintf(stderr, "FAILURE: could not add native libs to the APK.\n"); return 1; }
        for (int i = 0; i < ne; i++) free(ents[i].data);
        free(ents);
    }

    /* 5. zipaligner */
    t0 = now_sec();
    printf("> Task :zipalign%s\n", Variant);
    char *z_args[] = { zipaligner, "-f", "-p", "4", "build/unaligned.apk", "build/aligned.apk", NULL };
    if (run_cmd(z_args, false) != 0) { fprintf(stderr, "FAILURE: Task :zipalignRelease failed.\n"); return 1; }
    LOG_INFO("  Aligned APK build/aligned.apk (%ld bytes) in %s\n",
             file_size("build/aligned.apk"), fmt_dur(now_sec() - t0));

    /* 6. packageRelease: resolve keystore.jks and sign via apksigner.jar (fallback to apksigner binary) */
    t0 = now_sec();
    printf("> Task :package%s\n", Variant);
    char cfg_ks[1100], cfg_ks_pass[120], cfg_key_pass[120];
    if (!cli_ks && cfg->ks_file[0] && strcmp(variant, "release") == 0) {
        const char *cands[] = { cfg->ks_file, NULL, NULL };
        char alt1[1100], alt2[1100];
        snprintf(alt1, sizeof(alt1), "%s/%s", module_dir, cfg->ks_file);
        snprintf(alt2, sizeof(alt2), "../%s", cfg->ks_file);
        cands[1] = alt1; cands[2] = alt2;
        for (int i = 0; i < 3; i++) if (file_exists(cands[i])) { snprintf(cfg_ks, sizeof(cfg_ks), "%s", cands[i]); cli_ks = cfg_ks; break; }
        if (cli_ks) {
            if (cfg->ks_pass[0]) { snprintf(cfg_ks_pass, sizeof(cfg_ks_pass), "pass:%s", cfg->ks_pass); cli_ks_pass = cfg_ks_pass; }
            if (cfg->ks_alias[0]) cli_ks_alias = cfg->ks_alias;
            snprintf(cfg_key_pass, sizeof(cfg_key_pass), "pass:%s", cfg->key_pass[0] ? cfg->key_pass : cfg->ks_pass);
            cli_key_pass = cfg_key_pass;
            LOG_INFO("  Using signingConfig keystore %s (alias %s)\n", cli_ks, cli_ks_alias);
        } else LOG_INFO("  signingConfig storeFile '%s' not found - using the default keystore\n", cfg->ks_file);
    }
    char ks_path[1536];
    resolve_keystore(cli_ks, tools_dir, home, ks_path, sizeof(ks_path));
    if (!file_exists(ks_path)) {
        LOG_INFO("  Generating default keystore at %s\n", ks_path);
        char *kt_args[] = {
            "keytool", "-genkeypair", "-v", "-keystore", ks_path, "-storetype", "PKCS12",
            "-storepass", "android", "-alias", "androiddebugkey",
            "-keypass", "android", "-keyalg", "RSA", "-keysize", "2048",
            "-validity", "10000", "-dname", "CN=Android Debug,O=Android,C=US", NULL
        };
        if (run_cmd(kt_args, true) != 0) { fprintf(stderr, "FAILURE: keytool keystore generation failed.\n"); return 1; }
    }
    LOG_INFO("  Using keystore: %s\n", ks_path);

    char jar_path[1280];
    if (find_apksigner_jar(tools_dir, home, jar_path, sizeof(jar_path))) {
        LOG_INFO("  Using real apksigner.jar: %s\n", jar_path);
        char *s_args[] = {
            "java", "-jar", jar_path, "sign",
            "--ks", ks_path, "--ks-pass", (char *)cli_ks_pass,
            "--ks-key-alias", (char *)cli_ks_alias, "--key-pass", (char *)cli_key_pass,
            "--out", out_apk, "build/aligned.apk", NULL
        };
        if (run_cmd(s_args, true) != 0) { fprintf(stderr, "FAILURE: Task :packageRelease (apksigner.jar) failed.\n"); return 1; }
    } else {
        LOG_INFO("  apksigner.jar not found; using native apksigner: %s\n", apksigner_bin);
        char *s_args[] = {
            apksigner_bin, "sign", "--ks", ks_path, "--ks-pass", (char *)cli_ks_pass,
            "--ks-key-alias", (char *)cli_ks_alias, "--key-pass", (char *)cli_key_pass,
            "--out", out_apk, "build/aligned.apk", NULL
        };
        if (run_cmd(s_args, false) != 0) { fprintf(stderr, "FAILURE: Task :packageRelease failed.\n"); return 1; }
    }
    LOG_INFO("  Signed %s (%ld bytes) in %s\n", out_apk, file_size(out_apk), fmt_dur(now_sec() - t0));

    if (is_app_module) {
        char odir[200], opath[260];
        snprintf(odir, sizeof(odir), "app/build/outputs/apk/%s", variant);
        snprintf(opath, sizeof(opath), "%s/app-%s.apk", odir, variant);
        mkdir_p(odir);
        if (copy_file(out_apk, opath)) LOG_INFO("  Copied APK to %s\n", opath);
    }

    printf("> Task :assemble%s\n", Variant);
    printf("\nBUILD SUCCESSFUL IN %s\n", fmt_dur(now_sec() - t_start));
    printf("9 actionable tasks: %d executed, 1 up-to-date\n", nkt > 0 ? 8 : 7);
    LOG_INFO("APK ready: %s (%ld bytes)\n", out_apk, file_size(out_apk));
    if (strncmp(task, "install", 7) == 0) {
        printf("> Task :%s\n", task);
        char *i_args[] = { "adb", "install", "-r", out_apk, NULL };
        if (run_cmd(i_args, true) != 0) { fprintf(stderr, "FAILURE: adb install failed (is a device connected and is adb on PATH?).\n"); return 1; }
    }
    return 0;
}
