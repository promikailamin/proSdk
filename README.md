# proSdk

`proSdk` is a small, self-contained Android SDK/toolchain for building Android apps
the fastest way. It ships compact C implementations of the usual Android build
tools plus a lightweight Gradle-compatible build driver, so you can compile,
dex, package, align and sign APKs without the full Android Studio toolchain.

## Included tools

| Tool | Description |
|------|-------------|
| `javac` | Minimal Java compiler (subset of the Java language) |
| `kotlinc` | Minimal Kotlin compiler |
| `d8` | DEX compiler with multi-dex support |
| `aapt2` | Resource compiler / linker (`resources.arsc`, `R.java`) |
| `zipaligner` | APK zip alignment |
| `apksigner` | APK signing (v2) |
| `gradle` | Tiny Gradle-compatible build driver |

The prebuilt binaries in this repository target Android `arm64` (Termux/device
use). On other systems, build the tools for the host first with `make`; the
same C sources build on Linux, macOS and Android.

## Install

```sh
sh install.sh
```

This installs the six tools and a `gradle` launcher into
`$HOME/android-sdk/tools/latest`, and copies the default `keystore.jks` next to
it. Add the tools directory to your `PATH` so the `gradle` launcher is available:

```sh
export PATH="$HOME/android-sdk/tools/latest:$PATH"
```

When the current directory does not already contain a `gradle/` directory, the
script also creates a `./gradle` launcher for convenience.

You can choose a custom destination:

```sh
sh install.sh /path/to/android-sdk/tools/latest
```

Building apps also requires an Android platform `android.jar`, for example
`$HOME/platforms/android-35/android.jar`. A minimal stub is provided at
`platform/android-37/android.jar` (set `ANDROID_JAR` to it) so the toolchain
builds a signed APK with no Android SDK installed.

## Build from source

```sh
make          # build + install for the host architecture
make arm64    # cross-compile the arm64 binaries
make test     # run the javac, d8 and aapt2 test suites
make clean
```

Cross-compiling arm64 needs `aarch64-linux-gnu-gcc`; `apksigner` also needs
zlib and OpenSSL headers.

## Usage

```sh
cd examples/MultiModule
GRADLE_REPOS=$PWD/../m2repo gradle assembleDebug --offline
gradle dependencies
```

See `examples/README.md` for more, including the local Maven repo layout, a
multi-module project and AAR/JNI handling. `ClockTapM3/` is a Material 3 sample
that builds with the minimal toolchain, targets Android API 37 and includes
unit tests (see `ClockTapM3/README.md`).

See `CHANGES.md` for the latest toolchain changes.

## Automation

`.github/workflows/opencode.yml` runs the OpenCode agent when an issue is
opened. It authenticates with the repository `PAT_TOKEN` secret, so make sure
that secret is configured for this repository.
