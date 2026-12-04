# ProSdk Material 3

A Material 3 (Material You) showcase that is compiled, dexed, packaged, aligned
and signed entirely by the proSdk toolchain.

## Design

The screen uses the Material 3 baseline palette, 24dp cards, pill-shaped
buttons, tonal chips and an elevated FAB. Because the compact proSdk `aapt2`
does not process external AAR styles/attrs, the app deliberately uses platform
views and builds its rounded surfaces with `GradientDrawable` in Java. This
keeps the project self-contained and buildable offline.

## Build

Build the proSdk tools first (or install them with `sh install.sh`):

```sh
cd ProSdkMaterial3
ANDROID_TOOLS_DIR=$HOME/android-sdk/tools/latest \
ANDROID_JAR=$HOME/platforms/android-37/android.jar \
gradle assembleDebug
```

The APK is written to `app/build/outputs/apk/debug/app-debug.apk`. Release
builds use the proSdk default keystore:

```sh
gradle assembleRelease
```
