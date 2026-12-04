# Material 3 Showcase

A full Material 3 showcase built with the official Android Gradle Plugin and
the latest stable Material Components for Android (`com.google.android.material:material:1.14.0`).

It exercises the Material 3 theme, `MaterialToolbar`, `MaterialCardView`,
assist chips, an outlined `TextInputLayout`, `MaterialSwitch`, filled/tonal/
outlined buttons, an extended FAB, a bottom navigation bar and a `Snackbar`.

## Build

The CI builds this app entirely with the proSdk toolchain (`aapt2`, `javac`,
`d8`, `zipaligner`, `apksigner`), not the Android Gradle Plugin:

```sh
cd Material3Showcase
ANDROID_TOOLS_DIR=$HOME/android-sdk/tools/latest \
ANDROID_JAR=$HOME/platforms/android-37/android.jar \
gradle assembleDebug
```

It needs a compile-time Android platform 37 `android.jar` and network access on
the first build to resolve Material Components 1.14.0 and AppCompat 1.8.0. The
APK is written to `app/build/outputs/apk/debug/app-debug.apk`. Release builds
use the proSdk default keystore.
