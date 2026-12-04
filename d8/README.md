# d8

A fast, standalone native C99 `d8` (`.class`/`.jar`/`.zip`/directory to Android `.dex` compiler) with official `d8` CLI flags, Java/package name randomization, multi-dex, and quiet operation.

## Building
```sh
make        # size-optimized native binary (d8)
make fast   # -O3 speed-optimized native binary (d8)
make arm64  # ARM64 binary (native on arm64, or aarch64-linux-gnu-gcc cross-compile)
```

## Features
- **All DEX Versions (`--min-api`)**: `035` (API 1–23), `037` (API 24–25), `038` (API 26–27), `039` (API 28–29), `040` (API 30–34), `041` (API 35+).
- **Obfuscation & Randomization**: `--obfuscate` / `--randomize`, `--randomize-pkg`, `--repackage-classes <pkg>`, `--keep <class>`, `--seed <num>`, `--pg-map-output <mapping.txt>`.
- **Packaging & Outputs**: `.class`, `.jar`, `.zip`, and directory inputs; `classes.dex`, `--multi-dex` (`classes.dex`, `classes2.dex`, ...), `--file-per-class`, and `.jar`/`.zip` output via `--output`.
- **Full CLI Compatibility**: `--release`, `--debug`, `--intermediate`, `--no-desugaring`, `--force-jumbo-strings`, `--lib`, `--classpath`, `--main-dex-list`, `--pg-conf`, `@argfile`, `--version`, `--help`.
- **Bytecode Translation**: `int`/`long`/`float`/`double` arithmetic & conversions, comparisons, arrays (`newarray`/`anewarray`), `try`/`catch` exception tables, `monitorenter`/`monitorexit`, fields, and method invocations.
