# gradle (native runner) - dependency & library features

Reads `build.gradle` / `build.gradle.kts` (+ settings/root scripts for repositories). Supported subset:

* `minSdk`, `targetSdk`, `compileSdk`, `versionCode`, `versionName`, `applicationId`, `ndk { abiFilters ... }`
* `repositories { google(); mavenCentral(); mavenLocal(); maven { url '...' } }` (also `file:` / absolute paths)
* `dependencies { implementation|api|compileOnly|runtimeOnly 'group:artifact:version[@aar]' }`,
  `files('libs/x.jar')`, `fileTree(dir: 'libs', ...)`, simple `def v = '1.0'` / `$v` interpolation
* Maven resolution: parent POMs, properties, dependencyManagement, BOM import, scopes, optional deps,
  version ranges (lower bound), highest-version-wins conflicts; cache in `~/.m2/repository` (`M2_REPO`)
* Downloads via `curl` (Google Maven / Maven Central); `--offline`, `--refresh-dependencies`
* `libs/*.jar`, `libs/*.aar`, AAR contents: classes.jar, libs/*.jar, res, assets, jni/<abi>/*.so, manifest
* Native libs: `libs/<abi>/*.so`, `libs/lib*.so` (ABI detected from the ELF header), `jniLibs/<abi>/*.so`;
  packaged stored under `lib/<abi>/` and aligned to 16 KB
* Manifest merge (permissions, features, activities/services/receivers/providers/meta-data), library `R.java`
* `namespace` (R / BuildConfig package; the manifest may omit `package=`), `applicationId`, generated `BuildConfig.java`
  (DEBUG, APPLICATION_ID, BUILD_TYPE, VERSION_CODE, VERSION_NAME); aapt2 injects `package`, `versionCode`,
  `versionName` and `<uses-sdk>` when the manifest has none
* Variants: `assembleDebug` -> `build/app-debug.apk`, `assembleRelease` -> `build/app-release.apk`
  (also copied to `app/build/outputs/apk/<variant>/`)
* `signingConfigs { release { storeFile file('x.jks'); storePassword ..; keyAlias ..; keyPassword .. } }` for release
* BOM: `implementation platform('g:a:v')` + version-less dependencies; `exclude group:/module:` (applied globally)
* Local library modules: `include ':lib'` + `implementation project(':lib')` (java, res, assets, manifest, jniLibs, libs/,
  and the module's own dependencies); standard `app/src/main/{java,res,assets,jniLibs}` layout, or the flat layout
* Tasks: `assembleRelease`, `assembleDebug`, `build`, `installRelease`, `installDebug`, `dependencies`, `tasks`, `clean`

NOT supported: Gradle plugins/Groovy/Kotlin DSL evaluation (the build script is scanned, not executed),
Gradle `.module` metadata, per-dependency exclusions, annotation processors/kapt/ksp, productFlavors,
buildTypes customisation, buildConfigField/resValue, manifestPlaceholders, sourceSets, tests, lint,
ProGuard/R8, multidex, Kotlin compilation of real Kotlin, Material 3 builds (see ClockTapM3/README.md).
