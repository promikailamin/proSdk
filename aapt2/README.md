# aapt2

A fast, compact native C99 `aapt2` implementation supporting `compile`, `link`, `dump`, `version`, and `help`.

## Building
```sh
make        # size-optimized native binary (aapt2)
make fast   # -O3 speed-optimized native binary (aapt2)
make arm64  # ARM64 binary (native on arm64, or aarch64-linux-gnu-gcc cross-compile)
```

## Usage
```sh
./aapt2 compile --dir res -o compiled.zip
./aapt2 link --manifest AndroidManifest.xml -o app.apk --java gen/ compiled.zip
./aapt2 dump xmltree app.apk AndroidManifest.xml
```
